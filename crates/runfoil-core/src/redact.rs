//! Redaction before persistence (profile `runfoil-redact/1`).
//!
//! Redaction runs on every event as it leaves the parser, on live-capture argv, and on the
//! imported file name, *before* anything is written. The evidence manifest therefore covers
//! the redacted bytes; the raw input is never persisted by Runfoil. The exact rules are
//! listed in `docs/PRIVACY.md`; in short:
//!
//! * I/O payload buffers of read/write/send/recv-style syscalls, extended-attribute values
//!   and the buffers of iovec arrays (named `iov_base` fields, and the first string of an
//!   unnamed `{"data", 4}` iovec element) are replaced by their length;
//! * environment variable values in `execve` envp arrays (names are kept);
//! * command-line secrets: a whole `--secret-option=VALUE` or `SECRET_NAME=VALUE` argument
//!   (everything after the first `=`, also for a nested `--set=password=VALUE`), the
//!   argument after a split `--secret-option`, and a few program-specific forms
//!   (`mysql -pVALUE`, `sshpass -p VALUE`, `redis-cli -a VALUE`, `curl -u user:VALUE`,
//!   `wget --user=user:VALUE`, `keytool -storepass VALUE`, `openssl -passin pass:VALUE`);
//!   the split and program-specific forms also between the shell words of command strings
//!   (`sh -c '…'`);
//! * credential-bearing URL user-info (`scheme://user:secret@host`, also when the secret
//!   contains an unencoded `/`, `?`, `#`, `@` or quote) and sensitive query parameters
//!   (`?token=…`);
//! * `key=value`, `key = value`, `KEY:=value`, `key: value`, `key="quoted value"` and JSON
//!   `"key": "value"` pairs whose key names a secret (password, token, api key,
//!   authorization, cookie, bearer, …), the value being the whole shell word;
//! * every `Authorization:`-style header line, to the end of that line (or the closing
//!   quote), and its continuation lines;
//! * well-known token shapes (GitHub, GitLab, Slack, AWS access key IDs, JWTs, PEM private
//!   key headers, `sk-` style API keys);
//! * in strings the tracer or the parser cut short, a URL password or a known token prefix
//!   that runs into the cut.
//!
//! Optional: home-directory user names in paths (`/home/<user>/` → `/home/[USER]/`, read
//! lexically: `.`, `..` and empty components are never taken for the user), also inside
//! non-UTF-8 byte strings.
//!
//! Every pass is linear in the length of the text, and redacting already-redacted text
//! changes nothing. Redaction is pattern-based: a secret in an unrecognized position or
//! shape is not detected. Residual risk is documented in `docs/PRIVACY.md`.

use crate::model::{Arg, Event, Field, RedactionInfo};
use crate::version::REDACTION_PROFILE;

/// Replacement marker inserted into strings.
pub const MARK: &str = "[REDACTED]";

/// Redaction policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedactionPolicy {
    /// Replace I/O payload buffers with their length. Default `true`.
    pub payloads: bool,
    /// Drop environment variable values (keep names). Default `true`.
    pub env_values: bool,
    /// Replace home-directory user names in paths. Default `false`.
    pub home_paths: bool,
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self {
            payloads: true,
            env_values: true,
            home_paths: false,
        }
    }
}

/// Stateful redactor that counts replacements.
#[derive(Debug, Clone)]
pub struct Redactor {
    policy: RedactionPolicy,
    count: u64,
}

/// Key fragments that mark a value as secret (compared case-insensitively, after removing
/// `-`, `_` and `.`).
const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "authorization",
    "auth",
    "bearer",
    "cookie",
    "sessionid",
    "session",
    "signature",
    "sig",
    "key",
];

/// Keys that contain a fragment above but are known not to carry secrets.
const SAFE_KEYS: &[&str] = &[
    "keyboard",
    "keymap",
    "monkey",
    "keyring",
    "author",
    "authority",
    "oauthcallback",
    "pwdfile",
    "sigaction",
    "signal",
    "keepalive",
    "hotkey",
    "keys",
];

/// Syscalls whose buffer arguments are payloads, with the positional index of the buffer
/// argument (an empty list means: only payload fields inside structures and iovec arrays).
const PAYLOAD_SYSCALLS: &[(&str, &[usize])] = &[
    ("read", &[1]),
    ("write", &[1]),
    ("pread64", &[1]),
    ("pwrite64", &[1]),
    ("pread", &[1]),
    ("pwrite", &[1]),
    ("readv", &[]),
    ("writev", &[]),
    ("preadv", &[]),
    ("pwritev", &[]),
    ("preadv2", &[]),
    ("pwritev2", &[]),
    ("send", &[1]),
    ("sendto", &[1]),
    ("recv", &[1]),
    ("recvfrom", &[1]),
    ("sendmsg", &[]),
    ("recvmsg", &[]),
    ("sendmmsg", &[]),
    ("recvmmsg", &[]),
    ("vmsplice", &[]),
    ("process_vm_readv", &[]),
    ("process_vm_writev", &[]),
    ("msgsnd", &[1]),
    ("msgrcv", &[1]),
    ("mq_timedsend", &[1]),
    ("mq_timedreceive", &[1]),
    ("add_key", &[2]),
    ("keyctl", &[1, 2, 3, 4]),
    ("request_key", &[2]),
    ("getrandom", &[0]),
    ("setxattr", &[2]),
    ("lsetxattr", &[2]),
    ("fsetxattr", &[2]),
    ("getxattr", &[2]),
    ("lgetxattr", &[2]),
    ("fgetxattr", &[2]),
    ("setxattrat", &[]),
    ("getxattrat", &[]),
];

/// True for a syscall whose buffers [`Redactor::redact_event`] treats as payload (by
/// argument position, inside iovec arrays or in `value` fields). Importers use it to apply
/// payload redaction to records whose argument positions are unknown.
pub fn is_payload_syscall(name: &str) -> bool {
    PAYLOAD_SYSCALLS.iter().any(|(n, _)| *n == name)
}

/// Struct field names whose string values are payload buffers.
const PAYLOAD_FIELDS: &[&str] = &["iov_base", "msg_control"];

/// Syscalls that carry iovec arrays. Older strace versions print an iovec element without
/// field names (`[{"data", 4}]`); for these syscalls the first string member of such an
/// unnamed element is the buffer.
const IOVEC_SYSCALLS: &[&str] = &[
    "readv",
    "writev",
    "preadv",
    "pwritev",
    "preadv2",
    "pwritev2",
    "sendmsg",
    "recvmsg",
    "sendmmsg",
    "recvmmsg",
    "vmsplice",
    "process_vm_readv",
    "process_vm_writev",
];

/// Syscalls whose `struct xattr_args` argument holds the attribute value in a `value` field.
const XATTR_ARGS_SYSCALLS: &[&str] = &["setxattrat", "getxattrat"];

/// Where payload buffers sit inside the structures of one syscall.
#[derive(Debug, Clone, Copy)]
struct PayloadShape {
    /// The first string of an unnamed struct inside an array is a buffer (iovec).
    unnamed_iovec: bool,
    /// A field named `value` is a buffer (`struct xattr_args`).
    value_field: bool,
}

impl Redactor {
    /// Creates a redactor with `policy`.
    pub fn new(policy: RedactionPolicy) -> Self {
        Self { policy, count: 0 }
    }

    /// The policy in force.
    pub fn policy(&self) -> RedactionPolicy {
        self.policy
    }

    /// Number of values replaced so far.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Redaction metadata for the evidence document.
    pub fn info(&self) -> RedactionInfo {
        RedactionInfo {
            profile: REDACTION_PROFILE.to_string(),
            payloads: self.policy.payloads,
            env_values: self.policy.env_values,
            home_paths: self.policy.home_paths,
            redacted_values: self.count,
        }
    }

    /// Redacts secrets in free-form text (paths, argv elements, descriptions).
    /// Returns the redacted text when anything changed.
    pub fn redact_text(&mut self, s: &str) -> Option<String> {
        self.redact_text_cut(s, false)
    }

    /// Like [`Redactor::redact_text`], for text that was cut short (by the tracer's string
    /// limit, Runfoil's own `max_string_bytes`, or the live-capture argument bound). Adds
    /// conservative tail rules: a URL whose user-info runs into the cut (no `@` left, or no
    /// `/`, `?` or `#` after the last `@`) loses everything after the user name's `:`, and a
    /// known token prefix that runs into the cut is replaced whatever its remaining length.
    pub fn redact_truncated_text(&mut self, s: &str) -> Option<String> {
        self.redact_text_cut(s, true)
    }

    fn redact_text_cut(&mut self, s: &str, truncated: bool) -> Option<String> {
        let (out, n) = redact_text_inner(s, self.policy.home_paths, truncated);
        if n > 0 {
            self.count = self.count.saturating_add(n);
            Some(out)
        } else {
            None
        }
    }

    /// Redacts a program argument vector: whole `--secret=VALUE` / `SECRET=VALUE`
    /// arguments, split `--secret VALUE` pairs, program-specific credential options and,
    /// in every argument, the text patterns. Returns true when anything changed.
    pub fn redact_argv(&mut self, argv: &mut [String]) -> bool {
        self.redact_argv_marked(argv, &[])
    }

    /// Like [`Redactor::redact_argv`], where `truncated[i]` marks element `i` as cut short
    /// (for example by the live-capture element bound), so the tail rules of
    /// [`Redactor::redact_truncated_text`] apply to it. Missing entries mean "not cut".
    pub fn redact_argv_marked(&mut self, argv: &mut [String], truncated: &[bool]) -> bool {
        let mut changed = false;
        let mut scan = ArgvScan::default();
        for (i, item) in argv.iter_mut().enumerate() {
            let cut = truncated.get(i).copied().unwrap_or(false);
            match scan.step(item) {
                ArgvAction::Keep => {}
                ArgvAction::Whole => {
                    *item = MARK.to_string();
                    self.bump();
                    changed = true;
                    continue;
                }
                ArgvAction::From(off) => {
                    *item = match item.get(..off) {
                        Some(head) => format!("{head}{MARK}"),
                        None => MARK.to_string(),
                    };
                    self.bump();
                    changed = true;
                }
            }
            if let Some(r) = self.redact_text_cut(item, cut) {
                *item = r;
                changed = true;
            }
        }
        changed
    }

    /// Applies the full syscall-aware policy to an event in place and sets `ev.redacted`.
    pub fn redact_event(&mut self, ev: &mut Event) {
        let before = self.count;
        let name = ev.name.as_str();
        let payload_positions = if self.policy.payloads {
            PAYLOAD_SYSCALLS
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, p)| *p)
        } else {
            None
        };
        let shape = PayloadShape {
            unnamed_iovec: IOVEC_SYSCALLS.contains(&name),
            value_field: XATTR_ARGS_SYSCALLS.contains(&name),
        };
        let (argv_idx, envp_idx) = match name {
            "execve" => (Some(1), Some(2)),
            "execveat" => (Some(2), Some(3)),
            _ => (None, None),
        };

        for (i, arg) in ev.args.iter_mut().enumerate() {
            if let Some(pos) = payload_positions {
                if pos.contains(&i) {
                    self.redact_payload(arg);
                    continue;
                }
                self.redact_payload_fields(arg, shape);
            }
            if Some(i) == argv_idx {
                self.redact_argv_arg(arg);
            } else if Some(i) == envp_idx {
                self.redact_envp_arg(arg);
            } else {
                self.redact_arg(arg);
            }
        }
        if let Some(ret) = ev.ret.as_mut() {
            if let Some(p) = ret.fd_path.as_ref()
                && let Some(r) = self.redact_text(p)
            {
                ret.fd_path = Some(r);
            }
            if let Some(a) = ret.annotation.as_ref()
                && let Some(r) = self.redact_text(a)
            {
                ret.annotation = Some(r);
            }
        }
        if self.count != before {
            ev.redacted = true;
        }
    }

    fn bump(&mut self) {
        self.count = self.count.saturating_add(1);
    }

    /// Replaces any string content in `arg` with a payload marker.
    fn redact_payload(&mut self, arg: &mut Arg) {
        match arg {
            Arg::Str { v, .. } => {
                let len = v.len() as u64;
                *arg = Arg::Redacted {
                    reason: "payload".into(),
                    len: Some(len),
                };
                self.bump();
            }
            Arg::Bytes { hex, .. } => {
                let len = (hex.len() / 2) as u64;
                *arg = Arg::Redacted {
                    reason: "payload".into(),
                    len: Some(len),
                };
                self.bump();
            }
            Arg::Array { v, .. } => v.iter_mut().for_each(|a| self.redact_payload(a)),
            Arg::Struct { v, .. } => v.iter_mut().for_each(|f| self.redact_payload(&mut f.v)),
            Arg::InOut { before, after } => {
                self.redact_payload(before);
                self.redact_payload(after);
            }
            Arg::Expr { .. } => {
                *arg = Arg::Redacted {
                    reason: "payload".into(),
                    len: None,
                };
                self.bump();
            }
            _ => {}
        }
    }

    /// Redacts payload fields anywhere inside `arg`: `iov_base`/`msg_control` fields, and,
    /// depending on the syscall, unnamed iovec elements and `value` fields.
    fn redact_payload_fields(&mut self, arg: &mut Arg, shape: PayloadShape) {
        match arg {
            Arg::Struct { v, .. } => {
                for f in v.iter_mut() {
                    let payload = f.k.as_deref().is_some_and(|k| {
                        PAYLOAD_FIELDS.contains(&k) || (shape.value_field && k == "value")
                    });
                    if payload {
                        self.redact_payload(&mut f.v);
                    } else {
                        self.redact_payload_fields(&mut f.v, shape);
                    }
                }
            }
            Arg::Array { v, .. } => {
                for a in v.iter_mut() {
                    if shape.unnamed_iovec {
                        self.redact_unnamed_iovec(a);
                    }
                    // Also look inside the element (an unnamed `mmsghdr` holds a named
                    // `msghdr` with its own `msg_iov`).
                    self.redact_payload_fields(a, shape);
                }
            }
            Arg::InOut { before, after } => {
                self.redact_payload_fields(before, shape);
                self.redact_payload_fields(after, shape);
            }
            _ => {}
        }
    }

    /// An iovec array element printed without field names (`{"data", 4}`): its first
    /// string member (also as a `"in" => "out"` pair) is the buffer.
    fn redact_unnamed_iovec(&mut self, a: &mut Arg) {
        let Arg::Struct { v, .. } = a else {
            return;
        };
        if v.iter().any(|f| f.k.is_some()) {
            return;
        }
        if let Some(f) = v.iter_mut().find(|f| {
            matches!(
                f.v,
                Arg::Str { .. } | Arg::Bytes { .. } | Arg::Expr { .. } | Arg::InOut { .. }
            )
        }) {
            self.redact_payload(&mut f.v);
        }
    }

    fn redact_argv_arg(&mut self, arg: &mut Arg) {
        match arg {
            Arg::Array { v, .. } => {
                let mut scan = ArgvScan::default();
                for item in v.iter_mut() {
                    let action = match item {
                        Arg::Str { v: s, .. } => scan.step(s),
                        Arg::Bytes { hex, .. } => match decode_hex(hex) {
                            Some(b) => scan.step(&String::from_utf8_lossy(&b)),
                            None => scan.skip(),
                        },
                        _ => scan.skip(),
                    };
                    match action {
                        ArgvAction::Keep => {}
                        ArgvAction::Whole => {
                            self.replace_argv_value(item, 0);
                            continue;
                        }
                        ArgvAction::From(off) => self.replace_argv_value(item, off),
                    }
                    self.redact_arg(item);
                }
            }
            other => self.redact_arg(other),
        }
    }

    /// Replaces an argv element's value: from byte `off` of its text to the end (`off` 0:
    /// the whole element).
    fn replace_argv_value(&mut self, item: &mut Arg, off: usize) {
        match item {
            Arg::Str { v, .. } => {
                *v = match v.get(..off) {
                    Some(head) => format!("{head}{MARK}"),
                    None => MARK.to_string(),
                };
            }
            Arg::Bytes { hex, truncated } => {
                // Keep a readable option prefix when it is valid UTF-8 (`--password=`);
                // otherwise drop the whole element.
                let head = decode_hex(hex).and_then(|b| {
                    let lossy = String::from_utf8_lossy(&b).into_owned();
                    lossy
                        .get(..off)
                        .filter(|h| off > 0 && !h.contains('\u{FFFD}'))
                        .map(str::to_string)
                });
                *item = match head {
                    Some(head) => Arg::Str {
                        v: format!("{head}{MARK}"),
                        truncated: *truncated,
                    },
                    None => Arg::Redacted {
                        reason: "argv_secret".into(),
                        len: None,
                    },
                };
            }
            _ => return,
        }
        self.bump();
    }

    fn redact_envp_arg(&mut self, arg: &mut Arg) {
        match arg {
            Arg::Array { v, .. } if self.policy.env_values => {
                for item in v.iter_mut() {
                    match item {
                        Arg::Str { v: s, .. } => {
                            if let Some((name, value)) = s.split_once('=') {
                                if value != MARK {
                                    *s = format!("{name}={MARK}");
                                    self.bump();
                                }
                            } else if let Some(r) = self.redact_text(s) {
                                *s = r;
                            }
                        }
                        Arg::Bytes { .. } => {
                            *item = Arg::Redacted {
                                reason: "env_value".into(),
                                len: None,
                            };
                            self.bump();
                        }
                        other => self.redact_arg(other),
                    }
                }
            }
            other => self.redact_arg(other),
        }
    }

    /// Generic pattern-based redaction of every string inside `arg`.
    fn redact_arg(&mut self, arg: &mut Arg) {
        match arg {
            Arg::Str { v, truncated } => {
                if let Some(r) = self.redact_text_cut(v, *truncated) {
                    *v = r;
                }
            }
            Arg::Bytes { hex, truncated } => {
                let Some(bytes) = decode_hex(hex) else {
                    return;
                };
                let lossy = String::from_utf8_lossy(&bytes);
                let (_, n) = redact_text_inner(&lossy, false, *truncated);
                if n > 0 {
                    let len = bytes.len() as u64;
                    *arg = Arg::Redacted {
                        reason: "secret_pattern".into(),
                        len: Some(len),
                    };
                    self.bump();
                    return;
                }
                if self.policy.home_paths {
                    let mut n = 0u64;
                    let out = redact_home_bytes(&bytes, &mut n);
                    if n > 0 {
                        self.count = self.count.saturating_add(n);
                        // The model keeps `Bytes` for text that is not valid UTF-8 only.
                        *arg = match String::from_utf8(out) {
                            Ok(v) => Arg::Str {
                                v,
                                truncated: *truncated,
                            },
                            Err(e) => Arg::Bytes {
                                hex: crate::digest::hex(e.as_bytes()),
                                truncated: *truncated,
                            },
                        };
                    }
                }
            }
            Arg::Fd { path, .. } => {
                if let Some(r) = self.redact_text(path) {
                    *path = r;
                }
            }
            Arg::Expr { v } => {
                if let Some(r) = self.redact_text(v) {
                    *v = r;
                }
            }
            Arg::Omitted { note: Some(n) } => {
                if let Some(r) = self.redact_text(n) {
                    *n = r;
                }
            }
            Arg::Array { v, .. } => v.iter_mut().for_each(|a| self.redact_arg(a)),
            Arg::Struct { v, .. } => {
                for Field { k, v } in v.iter_mut() {
                    if k.as_deref().is_some_and(is_secret_key)
                        && !matches!(
                            v,
                            Arg::Redacted { .. }
                                | Arg::Int { .. }
                                | Arg::Hex { .. }
                                | Arg::Sym { .. }
                                | Arg::Flags { .. }
                        )
                    {
                        *v = Arg::Redacted {
                            reason: "secret_field".into(),
                            len: None,
                        };
                        self.bump();
                        continue;
                    }
                    self.redact_arg(v);
                }
            }
            Arg::Call { args, .. } => args.iter_mut().for_each(|a| self.redact_arg(a)),
            Arg::InOut { before, after } => {
                self.redact_arg(before);
                self.redact_arg(after);
            }
            Arg::Flags { v } => {
                for f in v.iter_mut() {
                    if let Some(r) = self.redact_text(f) {
                        *f = r;
                    }
                }
            }
            Arg::Sym { v } | Arg::Num { v } | Arg::Hex { v } => {
                if let Some(r) = self.redact_text(v) {
                    *v = r;
                }
            }
            Arg::Int { .. } | Arg::Omitted { note: None } | Arg::Redacted { .. } => {}
        }
    }
}

fn normalize_key(k: &str) -> String {
    k.chars()
        .filter(|c| *c != '-' && *c != '_' && *c != '.')
        .flat_map(char::to_lowercase)
        .collect()
}

/// True when a key name designates a secret value.
pub fn is_secret_key(key: &str) -> bool {
    let trimmed = key.trim_start_matches('-');
    let k = normalize_key(trimmed);
    if k.is_empty() || SAFE_KEYS.iter().any(|s| k == *s) {
        return false;
    }
    let fragment = SECRET_KEYS.iter().any(|s| {
        if matches!(*s, "key" | "sig" | "auth" | "pwd") {
            // Short fragments only count as the whole key or as a suffix (`api_key`,
            // `x-auth`), to avoid matching e.g. `keyboard` or `signal`.
            k == *s || k.ends_with(s)
        } else {
            k.contains(s)
        }
    });
    // `pass` only as the whole key or after a separator (`--pass`, `db_pass`,
    // `proxy-pass`), never inside a word (`bypass`, `compass`).
    fragment || {
        let lower = trimmed.to_ascii_lowercase();
        lower == "pass"
            || ["-pass", "_pass", ".pass"]
                .iter()
                .any(|s| lower.ends_with(s))
    }
}

/// True for a command-line option that takes its secret value as the next argument
/// (`--password`, `--api-key`, `--token`). Options with `=` are whole-element secrets.
fn option_takes_secret(item: &str) -> bool {
    item.starts_with("--") && !item.contains('=') && item.len() > 2 && is_secret_key(item)
}

fn is_key_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.'
}

/// Programs with credential options that do not follow the `--secret value` convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ArgvProgram {
    #[default]
    Other,
    /// `mysql`, `mysqldump`, `mysqladmin`, `mariadb`, …: `-pVALUE` (attached only; a bare
    /// `-p` prompts, and the next argument is not the password).
    Mysql,
    /// `sshpass -p VALUE` / `-pVALUE`.
    Sshpass,
    /// `redis-cli -a VALUE`.
    RedisCli,
    /// `curl -u/-U/-E/--user/--proxy-user/--cert/--proxy-cert user:VALUE`.
    Curl,
    /// `wget --user/--proxy-user/--http-user/--ftp-user user:VALUE`.
    Wget,
    /// `keytool`, `jarsigner`: `-storepass VALUE`, `-keypass VALUE` (and the `-src…` /
    /// `-dest…` variants, `-new VALUE`).
    Keytool,
    /// `openssl`: `-passin`, `-passout`, `-pass`, `-password` with `pass:VALUE`, and
    /// `-k VALUE` / `-K VALUE`.
    Openssl,
}

/// The program an argument names (its base name), when it is one of [`ArgvProgram`].
fn argv_program(item: &str) -> Option<ArgvProgram> {
    if item.starts_with('-') {
        return None;
    }
    let base = item.rsplit('/').next().unwrap_or(item);
    Some(match base {
        "mysql" | "mysqldump" | "mysqladmin" | "mysqlimport" | "mysqlshow" | "mysqlcheck"
        | "mysqlpump" | "mysqlslap" | "mysqlbinlog" | "mariadb" | "mariadb-dump"
        | "mariadb-admin" | "mariadb-import" | "mariadb-show" | "mariadb-check"
        | "mariadb-slap" | "mariadb-binlog" => ArgvProgram::Mysql,
        "sshpass" => ArgvProgram::Sshpass,
        "redis-cli" | "valkey-cli" => ArgvProgram::RedisCli,
        "curl" => ArgvProgram::Curl,
        "wget" => ArgvProgram::Wget,
        "keytool" | "jarsigner" => ArgvProgram::Keytool,
        "openssl" => ArgvProgram::Openssl,
        _ => return None,
    })
}

/// Offset of the secret value in a whole `--NAME=VALUE`, `-NAME=VALUE` or `NAME=VALUE`
/// element (everything after the first `=`, when NAME designates a secret), also when the
/// secret pair is nested in the value of another one: `--set=password=VALUE`,
/// `--set=user=bob,password=VALUE`. A nested key is the run of key characters before an `=`
/// that follows an earlier `=` or a `,` after one; keys after `?`, `&` or `;` (query
/// parameters) are left to the text rules.
fn assignment_value_offset(item: &str) -> Option<usize> {
    let bytes = item.as_bytes();
    let body = item.len() - item.trim_start_matches('-').len();
    let mut seen_eq = false;
    for (eq, _) in item.match_indices('=') {
        if eq < body {
            continue;
        }
        let mut ks = eq;
        while ks > body && is_key_char(bytes[ks - 1]) {
            ks -= 1;
        }
        let anchored = ks == body || (seen_eq && matches!(bytes[ks - 1], b'=' | b','));
        if !anchored && !seen_eq {
            // The element does not start with `NAME=`: not an assignment.
            return None;
        }
        if anchored && ks < eq && is_secret_key(&item[ks..eq]) {
            return Some(eq + 1);
        }
        seen_eq = true;
    }
    None
}

/// What to do with one argv element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgvAction {
    /// Only the text patterns apply.
    Keep,
    /// The whole element is a secret value.
    Whole,
    /// Everything from this byte offset (a char boundary after an ASCII `=`, `:` or short
    /// option) is a secret value.
    From(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ArgvPending {
    #[default]
    None,
    /// The next element is a secret value.
    Value,
    /// The next element is `user:secret`.
    UserPass,
    /// The next element is an OpenSSL pass phrase argument: `pass:secret` is a secret,
    /// `env:VAR`, `file:PATH`, `fd:N` and `stdin` are not.
    PassArg,
}

/// Left-to-right state over one argument vector.
#[derive(Debug, Default)]
struct ArgvScan {
    program: ArgvProgram,
    pending: ArgvPending,
}

/// `From(off)` unless the value at `off` is empty or already redacted.
fn value_from(item: &str, off: usize) -> ArgvAction {
    match item.get(off..) {
        Some(v) if !v.is_empty() && v != MARK => ArgvAction::From(off),
        _ => ArgvAction::Keep,
    }
}

/// `user:secret` starting at `off`: everything after the first `:`.
fn user_pass_from(item: &str, off: usize) -> ArgvAction {
    match item.get(off..).and_then(|v| v.find(':')) {
        Some(c) => value_from(item, off + c + 1),
        None => ArgvAction::Keep,
    }
}

impl ArgvScan {
    /// A non-string element: it consumes any pending value.
    fn skip(&mut self) -> ArgvAction {
        self.pending = ArgvPending::None;
        ArgvAction::Keep
    }

    /// One argument vector element.
    fn step(&mut self, item: &str) -> ArgvAction {
        self.step_word(item, true)
    }

    /// One element, or one word of a command string. `whole` enables the whole-element
    /// `--NAME=VALUE` / `NAME=VALUE` rule (on for argument vector elements; off for words of
    /// a command string, whose `key=value` pairs the text rules handle).
    fn step_word(&mut self, item: &str, whole: bool) -> ArgvAction {
        match std::mem::take(&mut self.pending) {
            ArgvPending::Value if item == MARK => return ArgvAction::Keep,
            ArgvPending::Value => return ArgvAction::Whole,
            ArgvPending::UserPass => return user_pass_from(item, 0),
            ArgvPending::PassArg => {
                return if item.starts_with("pass:") {
                    value_from(item, 5)
                } else {
                    ArgvAction::Keep
                };
            }
            ArgvPending::None => {}
        }
        if let Some(p) = argv_program(item) {
            self.program = p;
            return ArgvAction::Keep;
        }
        // `sshpass` options end at the command it runs (`sshpass -p X ssh -p 22 host`).
        if self.program == ArgvProgram::Sshpass && !item.starts_with('-') {
            self.program = ArgvProgram::Other;
        }
        if let Some(action) = self.program_option(item) {
            return action;
        }
        // A whole `--secret=VALUE` or `SECRET_NAME=VALUE` element (also nested:
        // `--set=password=VALUE`): the value is everything after that `=`, whatever
        // characters it contains.
        if whole && let Some(off) = assignment_value_offset(item) {
            return value_from(item, off);
        }
        if option_takes_secret(item) {
            self.pending = ArgvPending::Value;
        }
        ArgvAction::Keep
    }

    /// Program-specific credential options.
    fn program_option(&mut self, item: &str) -> Option<ArgvAction> {
        let single_dash = item.starts_with('-') && !item.starts_with("--");
        match self.program {
            ArgvProgram::Other => None,
            ArgvProgram::Mysql => (single_dash && item.starts_with("-p") && item.len() > 2)
                .then(|| value_from(item, 2)),
            ArgvProgram::Sshpass => {
                if item == "-p" {
                    self.pending = ArgvPending::Value;
                    Some(ArgvAction::Keep)
                } else {
                    (single_dash && item.starts_with("-p")).then(|| value_from(item, 2))
                }
            }
            ArgvProgram::RedisCli => (item == "-a").then(|| {
                self.pending = ArgvPending::Value;
                ArgvAction::Keep
            }),
            ArgvProgram::Curl => {
                const SPLIT: &[&str] = &[
                    "-u",
                    "-U",
                    "-E",
                    "--user",
                    "--proxy-user",
                    "--cert",
                    "--proxy-cert",
                ];
                if SPLIT.contains(&item) {
                    self.pending = ArgvPending::UserPass;
                    Some(ArgvAction::Keep)
                } else if single_dash && ["-u", "-U", "-E"].iter().any(|o| item.starts_with(o)) {
                    Some(user_pass_from(item, 2))
                } else {
                    let (opt, _) = item.split_once('=')?;
                    SPLIT[3..]
                        .contains(&opt)
                        .then(|| user_pass_from(item, opt.len() + 1))
                }
            }
            ArgvProgram::Wget => {
                const SPLIT: &[&str] = &["--user", "--proxy-user", "--http-user", "--ftp-user"];
                if SPLIT.contains(&item) {
                    self.pending = ArgvPending::UserPass;
                    Some(ArgvAction::Keep)
                } else {
                    let (opt, _) = item.split_once('=')?;
                    SPLIT
                        .contains(&opt)
                        .then(|| user_pass_from(item, opt.len() + 1))
                }
            }
            ArgvProgram::Keytool => {
                const OPTS: &[&str] = &[
                    "-storepass",
                    "-keypass",
                    "-srcstorepass",
                    "-deststorepass",
                    "-srckeypass",
                    "-destkeypass",
                    "-new",
                ];
                if OPTS.contains(&item) {
                    self.pending = ArgvPending::Value;
                    Some(ArgvAction::Keep)
                } else {
                    let (opt, _) = item.split_once('=')?;
                    OPTS.contains(&opt).then(|| value_from(item, opt.len() + 1))
                }
            }
            ArgvProgram::Openssl => match item {
                "-passin" | "-passout" | "-pass" | "-password" => {
                    self.pending = ArgvPending::PassArg;
                    Some(ArgvAction::Keep)
                }
                "-k" | "-K" => {
                    self.pending = ArgvPending::Value;
                    Some(ArgvAction::Keep)
                }
                _ => None,
            },
        }
    }
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Upper bound on [`redact_text_inner`]'s passes. A pass only replaces text with markers,
/// so the passes settle quickly (in practice the second pass finds nothing new); the bound
/// keeps the cost linear whatever the input.
const MAX_TEXT_PASSES: usize = 8;

/// Core text redaction. Returns the redacted text and the number of replacements.
///
/// The passes interact (removing a value can join what a quote or space used to separate),
/// so the pipeline is repeated until it changes nothing. That makes redaction idempotent:
/// redacting already-redacted text finds nothing.
fn redact_text_inner(s: &str, home_paths: bool, truncated: bool) -> (String, u64) {
    let (mut out, mut n) = redact_text_pass(s, home_paths, truncated);
    if n == 0 {
        return (out, 0);
    }
    for _ in 1..MAX_TEXT_PASSES {
        let (next, m) = redact_text_pass(&out, home_paths, truncated);
        if m == 0 {
            break;
        }
        out = next;
        n = n.saturating_add(m);
    }
    (out, n)
}

/// One pass of every text rule, in order.
fn redact_text_pass(s: &str, home_paths: bool, truncated: bool) -> (String, u64) {
    let mut n = 0u64;
    if s.contains("PRIVATE KEY") && s.contains("-----BEGIN") {
        return (MARK.to_string(), 1);
    }
    let mut out = redact_command_words(s, &mut n);
    out = redact_url_userinfo(&out, &mut n);
    out = redact_header(&out, &mut n);
    out = redact_key_values(&out, &mut n);
    out = redact_token_shapes(&out, &mut n);
    if home_paths {
        out = redact_home(&out, &mut n);
    }
    if truncated {
        out = redact_cut_tail(&out, &mut n);
    }
    (out, n)
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// A quoted segment of a shell word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteKind {
    /// `'…'`: no escapes.
    Single = 0,
    /// `"…"`: a backslash escapes the next character.
    Double = 1,
    /// `$'…'` (ANSI-C quoting): a backslash escapes the next character.
    Ansi = 2,
}

/// Finds closing quotes, remembering failed searches so that a text full of unmatched
/// quotes is still scanned in linear time. A search that found no closing quote up to its
/// limit (the end of the line or of the text) also fails for every later opening of the
/// same kind before that limit.
#[derive(Debug)]
struct QuoteSearch {
    /// Searches stop at the end of the line.
    line_only: bool,
    /// Per [`QuoteKind`]: `(open, limit)` of the last failed search.
    failed: [Option<(usize, usize)>; 3],
}

impl QuoteSearch {
    fn new(line_only: bool) -> Self {
        Self {
            line_only,
            failed: [None; 3],
        }
    }

    /// Index of the quote closing the one at `open` (for [`QuoteKind::Ansi`], `open` is the
    /// `'` after the `$`).
    fn close(&mut self, bytes: &[u8], open: usize, kind: QuoteKind) -> Option<usize> {
        let k = kind as usize;
        if let Some((from, until)) = self.failed[k]
            && open > from
            && open < until
        {
            return None;
        }
        let (q, escapes) = match kind {
            QuoteKind::Single => (b'\'', false),
            QuoteKind::Double => (b'"', true),
            QuoteKind::Ansi => (b'\'', true),
        };
        let mut i = open + 1;
        while let Some(&c) = bytes.get(i) {
            if c == q {
                return Some(i);
            }
            if self.line_only && (c == b'\n' || c == b'\r') {
                break;
            }
            i += if escapes && c == b'\\' { 2 } else { 1 };
        }
        self.failed[k] = Some((open, i.min(bytes.len())));
        None
    }
}

/// One shell word of a command string: where it ends, its text with the shell quoting
/// removed, and for every byte of that text the raw index it came from and the quote that
/// encloses it (the byte to re-append when the value inside it is replaced).
#[derive(Debug, Default)]
struct ShellWord {
    end: usize,
    text: Vec<u8>,
    raw: Vec<usize>,
    quote: Vec<Option<u8>>,
}

impl ShellWord {
    fn push(&mut self, c: u8, raw: usize, quote: Option<u8>) {
        self.text.push(c);
        self.raw.push(raw);
        self.quote.push(quote);
    }
}

/// True for a byte that ends a shell word and the command it belongs to.
fn is_command_separator(bytes: &[u8], i: usize) -> bool {
    match bytes[i] {
        b'\n' | b';' | b'|' | b'(' | b')' | b'`' => true,
        // `&` separates commands next to whitespace or another operator; inside a word
        // (`?a=1&b=2`) it is text.
        b'&' => {
            let sep = |c: &u8| is_space(*c) || matches!(c, b'&' | b'|' | b';' | b'<' | b'>');
            i == 0 || sep(&bytes[i - 1]) || bytes.get(i + 1).is_none_or(sep)
        }
        _ => false,
    }
}

/// Reads the shell word starting at `start` (not whitespace or a separator).
fn read_shell_word(bytes: &[u8], start: usize, quotes: &mut QuoteSearch) -> ShellWord {
    let mut w = ShellWord::default();
    let mut i = start;
    while let Some(&c) = bytes.get(i) {
        if is_space(c) || matches!(c, b'<' | b'>') || is_command_separator(bytes, i) {
            break;
        }
        match c {
            b'\\' => match bytes.get(i + 1) {
                // A line continuation joins the word with the next line.
                Some(b'\n') => i += 2,
                Some(&d) => {
                    w.push(d, i + 1, None);
                    i += 2;
                }
                None => {
                    w.push(c, i, None);
                    i += 1;
                }
            },
            b'\'' | b'"' => {
                let kind = if c == b'"' {
                    QuoteKind::Double
                } else {
                    QuoteKind::Single
                };
                match quotes.close(bytes, i, kind) {
                    Some(close) => {
                        let mut k = i + 1;
                        while k < close {
                            if kind == QuoteKind::Double
                                && bytes[k] == b'\\'
                                && matches!(bytes.get(k + 1), Some(b'"' | b'\\'))
                            {
                                k += 1;
                            }
                            w.push(bytes[k], k, Some(c));
                            k += 1;
                        }
                        i = close + 1;
                    }
                    // An unmatched quote runs to the end of the line.
                    None => {
                        while let Some(&d) = bytes.get(i) {
                            if d == b'\n' || d == b'\r' {
                                break;
                            }
                            w.push(d, i, None);
                            i += 1;
                        }
                    }
                }
            }
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                match quotes.close(bytes, i + 1, QuoteKind::Ansi) {
                    Some(close) => {
                        let mut k = i + 2;
                        while k < close {
                            if bytes[k] == b'\\' && k + 1 < close {
                                k += 1;
                            }
                            w.push(bytes[k], k, Some(b'\''));
                            k += 1;
                        }
                        i = close + 1;
                    }
                    None => {
                        w.push(c, i, None);
                        i += 1;
                    }
                }
            }
            _ => {
                w.push(c, i, None);
                i += 1;
            }
        }
    }
    w.end = i;
    w
}

/// Command-line rules inside command strings (`sh -c '…'` scripts, a remote command, a
/// `make` recipe, any free text): the text is split into shell words (quotes, `$'…'` and
/// backslash escapes are honored; a quote without its closing quote runs to the end of the
/// line; `;`, `|`, `&`, `(`, `)`, backticks and line breaks start a new command), and the
/// argument vector rules that need word positions run over the words of each command: the
/// split `--secret VALUE` option and the program-specific credential options (`key=value`
/// words are left to [`redact_key_values`]). A replaced value is the whole shell word (or
/// its part after the option's `:` or short option), however it is quoted or escaped.
fn redact_command_words(s: &str, n: &mut u64) -> String {
    let bytes = s.as_bytes();
    let mut out = String::new();
    let mut last = 0usize;
    let mut scan = ArgvScan::default();
    let mut quotes = QuoteSearch::new(false);
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' && bytes.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        if is_command_separator(bytes, i) {
            scan = ArgvScan::default();
            i += 1;
            continue;
        }
        if is_space(c) || matches!(c, b'<' | b'>') {
            i += 1;
            continue;
        }
        let w = read_shell_word(bytes, i, &mut quotes);
        let end = w.end.max(i + 1);
        let text = String::from_utf8_lossy(&w.text);
        let action = scan.step_word(&text, false);
        // Where the replacement starts, and the quote to close after it.
        let span = match action {
            ArgvAction::Keep => None,
            ArgvAction::Whole => Some((i, None)),
            ArgvAction::From(off) => match off.checked_sub(1).and_then(|k| w.text.get(k)) {
                // The value starts after an ASCII `=`, `:` or option letter.
                Some(b) if b.is_ascii() => Some((w.raw[off - 1] + 1, w.quote[off - 1])),
                _ => Some((i, None)),
            },
        };
        if let Some((from, quote)) = span
            && s.is_char_boundary(from)
        {
            out.push_str(&s[last..from]);
            out.push_str(MARK);
            if let Some(q) = quote {
                out.push(char::from(q));
            }
            *n += 1;
            last = end;
        }
        i = end;
    }
    if last == 0 {
        return s.to_string();
    }
    out.push_str(&s[last..]);
    out
}

/// True when a host name (letters, digits, `.`, `-` and `_`, or a bracketed IPv6 literal),
/// optionally with a `:port`, starts at `p` and ends at the end of the text, `/`, `?`, `#`,
/// a quote or whitespace. `memo` keeps the last answer.
fn host_follows(bytes: &[u8], p: usize, memo: &mut Option<(usize, bool)>) -> bool {
    if let Some((q, answer)) = *memo
        && q == p
    {
        return answer;
    }
    let mut i = p;
    let host = if bytes.get(i) == Some(&b'[') {
        match bytes[i..].iter().position(|c| *c == b']') {
            Some(close) => {
                i += close + 1;
                true
            }
            None => false,
        }
    } else {
        while bytes
            .get(i)
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        {
            i += 1;
        }
        i > p
    };
    if host && bytes.get(i) == Some(&b':') {
        i += 1;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    let answer = host
        && bytes
            .get(i)
            .is_none_or(|c| matches!(c, b'/' | b'?' | b'#' | b'"' | b'\'') || is_space(*c));
    *memo = Some((p, answer));
    answer
}

/// True when the URL scheme that ends `before` (the text before `://`) is a web one, whose
/// URLs commonly have a port followed by a path, query or fragment holding an `@`.
fn is_web_scheme(before: &str) -> bool {
    let start = before
        .bytes()
        .rposition(|c| !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-')))
        .map_or(0, |p| p + 1);
    matches!(
        before[start..].to_ascii_lowercase().as_str(),
        "http" | "https" | "ws" | "wss" | "ftp" | "ftps"
    )
}

/// `scheme://user:pass@host` → `scheme://user:[REDACTED]@host`;
/// `scheme://token@host` → `scheme://[REDACTED]@host`.
///
/// The authority ends at `/`, `?`, `#`, whitespace or a quote, and everything before its
/// last `@` is user information. The password may contain those delimiters unencoded:
///
/// * the authority holds `user:` but no `@` and ends at `/`, `?` or `#`
///   (`postgres://app:pa/ss@db/x`): everything up to the last `@` before the next whitespace
///   or quote is the password, unless the authority is a bracketed IPv6 literal or the text
///   after `:` is a port (digits only). Digits count as a port only in `http`, `https`,
///   `ws`, `wss`, `ftp` and `ftps` URLs; in other schemes (`postgres://app:1234/x@db/y`) they
///   are a password when a host name follows that `@`;
/// * the authority holds `user:` but no `@` and ends at a quote (`https://u:pa'ss@host/`):
///   up to the last `@` before the next whitespace or quote, when a host name follows it;
/// * the authority holds `user:pa@ss` where the text after the `@` is not a host name (no
///   `.`) and ends at `/`, `?` or `#`, and a later `@` in the same token is followed by a
///   host name (`https://u:pa@ss/x@host/`): up to that later `@`.
fn redact_url_userinfo(s: &str, n: &mut u64) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut last = 0usize;
    let mut search = 0usize;
    // End of the whitespace/quote-delimited token holding the current authority end, and
    // the last `@` between the position it was computed from and that end (computed once
    // per token, so the pass stays linear).
    let mut token_end = 0usize;
    let mut token_last_at: Option<usize> = None;
    // The last [`host_follows`] answer (the same `@` is often asked about again).
    let mut host_memo: Option<(usize, bool)> = None;
    while let Some(rel) = s.get(search..).and_then(|t| t.find("://")) {
        let scheme_end = search + rel;
        let auth_start = scheme_end + 3;
        let auth_end = bytes[auth_start..]
            .iter()
            .position(|c| matches!(c, b'/' | b'?' | b'#' | b'"' | b'\'') || is_space(*c))
            .map_or(bytes.len(), |p| auth_start + p);
        let authority = &s[auth_start..auth_end];
        let end_byte = bytes.get(auth_end).copied();
        let delimited = matches!(end_byte, Some(b'/' | b'?' | b'#'));
        // The next `://` can start at the authority's last byte (`host://`), so resume the
        // search at the authority's start; it holds no other `://`.
        search = auth_start;
        if auth_end >= token_end {
            token_end = bytes[auth_end..]
                .iter()
                .position(|c| matches!(c, b'"' | b'\'') || is_space(*c))
                .map_or(bytes.len(), |p| auth_end + p);
            token_last_at = bytes[auth_end..token_end]
                .iter()
                .rposition(|c| *c == b'@')
                .map(|p| auth_end + p);
        }
        if let Some(at) = authority.rfind('@') {
            let userinfo = &authority[..at];
            let host = &authority[at + 1..];
            // `user:pa@ss/…@host`: an unencoded `@` and then `/`, `?` or `#` in the
            // password. The text after the first `@` is not a host name (no `.`), and a
            // later `@` in the same token is followed by one.
            if let Some(colon) = userinfo.find(':')
                && delimited
                && !host.contains('.')
                && !host.starts_with('[')
                && host != "localhost"
                && let Some(later) = token_last_at.filter(|p| *p >= auth_end)
                && host_follows(bytes, later + 1, &mut host_memo)
            {
                let pass_start = auth_start + colon + 1;
                out.push_str(&s[last..pass_start]);
                out.push_str(MARK);
                *n += 1;
                last = later;
                search = later;
                continue;
            }
            if !userinfo.is_empty() && userinfo != MARK && !userinfo.ends_with(&format!(":{MARK}"))
            {
                out.push_str(&s[last..auth_start]);
                match userinfo.split_once(':') {
                    Some((user, _)) => {
                        out.push_str(user);
                        out.push(':');
                        out.push_str(MARK);
                    }
                    None => out.push_str(MARK),
                }
                *n += 1;
                last = auth_start + at;
            }
            continue;
        }
        // Extended form: an unencoded `/`, `?`, `#` or quote inside the password.
        let Some(colon) = authority.find(':') else {
            continue;
        };
        let after = &authority[colon + 1..];
        let is_port = !after.is_empty() && after.bytes().all(|c| c.is_ascii_digit());
        let user = &authority[..colon];
        let quoted = matches!(end_byte, Some(b'"' | b'\''));
        if user.contains(['[', ']']) || !(delimited || quoted) {
            continue;
        }
        let at = if quoted {
            // A quote inside the password (`u:pa'ss@host`): the last `@` before the next
            // whitespace or the next quote, followed by a host name.
            if is_port {
                continue;
            }
            let stop = bytes[auth_end + 1..]
                .iter()
                .position(|c| matches!(c, b'"' | b'\'') || is_space(*c))
                .map_or(bytes.len(), |p| auth_end + 1 + p);
            bytes[auth_end + 1..stop]
                .iter()
                .rposition(|c| *c == b'@')
                .map(|p| auth_end + 1 + p)
                .filter(|p| host_follows(bytes, p + 1, &mut host_memo))
        } else if is_port {
            // Digits and then `/`, `?` or `#`: a port, except in a URL whose scheme is not
            // a web one (`postgres://app:1234/x@db/…`), when a host name follows the `@`.
            if is_web_scheme(&s[..scheme_end]) {
                continue;
            }
            token_last_at
                .filter(|p| *p >= auth_end)
                .filter(|p| host_follows(bytes, p + 1, &mut host_memo))
        } else {
            token_last_at.filter(|p| *p >= auth_end)
        };
        let Some(at) = at else {
            continue;
        };
        let pass_start = auth_start + colon + 1;
        let password = &s[pass_start..at];
        if password != MARK {
            out.push_str(&s[last..pass_start]);
            out.push_str(MARK);
            *n += 1;
            last = at;
        }
        search = at;
    }
    out.push_str(&s[last..]);
    out
}

/// How a header value continues on the next line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderContinuation {
    /// The value ended on its line.
    None,
    /// The header sits in a quoted string (`-H "Authorization: …`) that the line does not
    /// close: the value runs to the closing quote, across lines.
    Quoted(u8),
    /// An unquoted value whose line ends with a backslash (shell line continuation) or whose
    /// next line starts with a space or tab (HTTP header folding).
    Folded,
}

/// Position of the quote `q` that closes a quoted string continuing at the start of `line`
/// (a backslash escapes the next character inside `"`).
fn closing_quote(line: &[u8], q: u8) -> Option<usize> {
    let mut i = 0usize;
    while let Some(&c) = line.get(i) {
        if c == q {
            return Some(i);
        }
        i += if q == b'"' && c == b'\\' { 2 } else { 1 };
    }
    None
}

/// Replaces a continued header value (a whole continuation line, or its part before the
/// closing quote) unless it is blank or already replaced.
fn push_header_value(out: &mut String, value: &str, n: &mut u64) {
    if matches!(value.trim(), "" | MARK) {
        out.push_str(value);
    } else {
        out.push_str(MARK);
        *n += 1;
    }
}

/// The header rule on one line (or the rest of a line) that does not continue an earlier
/// value. Returns how the value of the last header found on it continues.
///
/// A header inside a quoted string (`-H 'Authorization: …'`) ends at the closing quote,
/// and the rest of the line is checked for further headers; otherwise the value runs to
/// the end of the line.
fn redact_header_line(
    mut line: &str,
    out: &mut String,
    n: &mut u64,
    folds: bool,
) -> HeaderContinuation {
    const HEADERS: &[&str] = &[
        "authorization:",
        "proxy-authorization:",
        "cookie:",
        "set-cookie:",
        "x-api-key:",
        "x-auth-token:",
        "x-amz-security-token:",
        "private-token:",
    ];
    loop {
        let lower = line.to_ascii_lowercase();
        let cut = HEADERS
            .iter()
            .filter_map(|h| lower.find(h).map(|p| (p, p + h.len())))
            .min_by_key(|(p, _)| *p);
        let Some((name, start)) = cut else {
            out.push_str(line);
            return HeaderContinuation::None;
        };
        let bytes = line.as_bytes();
        let quote = name
            .checked_sub(1)
            .map(|k| bytes[k])
            .filter(|c| matches!(c, b'"' | b'\''));
        let close = quote.and_then(|q| closing_quote(&bytes[start..], q).map(|c| start + c));
        let value_end = close.unwrap_or(line.len());
        if matches!(line[start..value_end].trim(), "" | MARK) {
            out.push_str(&line[..value_end]);
        } else {
            out.push_str(&line[..start]);
            out.push(' ');
            out.push_str(MARK);
            *n += 1;
        }
        match (quote, close) {
            // Closed on this line: look for more headers after the quote.
            (Some(_), Some(c)) => line = &line[c..],
            (Some(q), None) => return HeaderContinuation::Quoted(q),
            (None, _) if line.ends_with('\\') || folds => return HeaderContinuation::Folded,
            (None, _) => return HeaderContinuation::None,
        }
    }
}

/// `Authorization: Bearer xyz`, `Cookie: a=b`, `X-Api-Key: k` → value redacted to the end
/// of the line (header values may contain spaces), or, for a header inside a quoted string,
/// to the closing quote. Every line is handled on its own; on a line with several unquoted
/// headers the earliest one wins (the rest of the line is its value). A value that continues on the next line is redacted there too: inside a quoted string
/// that its line does not close, up to the closing quote; otherwise, while the line ends
/// with a backslash (shell line continuation) or the next line starts with a space or tab
/// (HTTP folding), the whole next line.
fn redact_header(s: &str, n: &mut u64) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    let mut cont = HeaderContinuation::None;
    while !rest.is_empty() {
        let line_end = rest.find(['\r', '\n']).unwrap_or(rest.len());
        let line = &rest[..line_end];
        // The line terminator: `\r\n`, `\r` or `\n`.
        let term_end = if rest[line_end..].starts_with("\r\n") {
            line_end + 2
        } else {
            (line_end + 1).min(rest.len())
        };
        let folds = matches!(rest.as_bytes().get(term_end), Some(b' ' | b'\t'));
        cont = match cont {
            HeaderContinuation::Quoted(q) => match closing_quote(line.as_bytes(), q) {
                Some(p) => {
                    push_header_value(&mut out, &line[..p], n);
                    redact_header_line(&line[p..], &mut out, n, folds)
                }
                None => {
                    push_header_value(&mut out, line, n);
                    HeaderContinuation::Quoted(q)
                }
            },
            HeaderContinuation::Folded => {
                push_header_value(&mut out, line, n);
                if line.ends_with('\\') || folds {
                    HeaderContinuation::Folded
                } else {
                    HeaderContinuation::None
                }
            }
            HeaderContinuation::None => redact_header_line(line, &mut out, n, folds),
        };
        out.push_str(&rest[line_end..term_end]);
        rest = &rest[term_end..];
    }
    out
}

/// Authentication schemes whose credential is the next word (`token: Bearer abc`).
const AUTH_SCHEMES: &[&str] = &["bearer", "basic", "digest", "token", "negotiate", "ntlm"];

/// True for a character that ends an unquoted value when it is followed by whitespace, the
/// end of the text or another such character (a closing quote, bracket or list separator).
fn is_closer(c: u8) -> bool {
    matches!(c, b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'')
}

/// End of an unquoted value starting at `start`: the next whitespace, a closer followed by
/// whitespace/end/another closer, and in query mode also `&` or `#`. Shell quoting inside
/// the value is honored, so the value is the whole shell word: a backslash-escaped space or
/// delimiter (`pa\ ss`), a quoted part (`ab'c d'`) and an ANSI-C part (`$'a b'`) belong to
/// it. A quote preceded by a backslash is text (escaped JSON: `\"abc\"`). A quote right
/// after a quoted part opens the next part (`'it'"'"'s'`) before it can close the value;
/// `glued` says that `start` follows a quoted part.
fn unquoted_value_end(
    bytes: &[u8],
    start: usize,
    query: bool,
    quotes: &mut QuoteSearch,
    glued: bool,
) -> usize {
    let mut i = start;
    let mut glued = glued;
    while let Some(&c) = bytes.get(i) {
        if glued && (c == b'\'' || c == b'"') {
            let kind = if c == b'"' {
                QuoteKind::Double
            } else {
                QuoteKind::Single
            };
            if let Some(close) = quotes.close(bytes, i, kind) {
                i = close + 1;
                continue;
            }
        }
        glued = false;
        // An earlier replacement is one unit: its closing `]` is not a closer.
        if c == b'[' && bytes[i..].starts_with(MARK.as_bytes()) {
            i += MARK.len();
            continue;
        }
        if is_space(c) || (query && matches!(c, b'&' | b'#')) {
            break;
        }
        if c == b'\\' {
            let escaped = bytes.get(i + 1).is_some_and(|d| {
                matches!(
                    d,
                    b' ' | b'\t' | b'#' | b'&' | b';' | b',' | b')' | b']' | b'}' | b'\\'
                )
            });
            i += if escaped { 2 } else { 1 };
            continue;
        }
        if is_closer(c)
            && bytes
                .get(i + 1)
                .is_none_or(|d| is_space(*d) || is_closer(*d))
        {
            break;
        }
        let open = match c {
            b'\'' | b'"' if i == 0 || bytes[i - 1] != b'\\' => {
                let kind = if c == b'"' {
                    QuoteKind::Double
                } else {
                    QuoteKind::Single
                };
                quotes.close(bytes, i, kind)
            }
            b'$' if bytes.get(i + 1) == Some(&b'\'') => quotes.close(bytes, i + 1, QuoteKind::Ansi),
            _ => None,
        };
        match open {
            Some(close) => {
                i = close + 1;
                glued = true;
            }
            None => i += 1,
        }
    }
    i
}

/// Span `(content_start, content_end, value_end)` of a quoted value opening at `start`:
/// up to the matching quote (a backslash escapes the next character inside `"`), or to the
/// end of the line when unclosed.
fn quoted_value(bytes: &[u8], start: usize) -> (usize, usize, usize) {
    let q = bytes[start];
    let mut i = start + 1;
    while let Some(&c) = bytes.get(i) {
        if c == q {
            return (start + 1, i, i + 1);
        }
        if c == b'\n' || c == b'\r' {
            break;
        }
        i += if c == b'\\' && q == b'"' { 2 } else { 1 };
    }
    let end = i.min(bytes.len());
    (start + 1, end, end)
}

/// Value span `(start, end, resume)` for a secret key whose separator ends at `vstart`;
/// `query` when the key follows `?`, `&` or `;`.
fn secret_value_span(
    bytes: &[u8],
    vstart: usize,
    query: bool,
    quotes: &mut QuoteSearch,
) -> (usize, usize, usize) {
    match bytes.get(vstart) {
        Some(b'"' | b'\'') => {
            let (cs, ce, after) = quoted_value(bytes, vstart);
            // A closed quote followed by more of the same shell word (`'a b'"c d"e`): the
            // whole word is the value.
            if after == ce + 1 {
                let end = unquoted_value_end(bytes, after, query, quotes, true);
                if end > after {
                    return (vstart, end, end);
                }
            }
            (cs, ce, after)
        }
        _ => {
            let mut end = unquoted_value_end(bytes, vstart, query, quotes, false);
            // `Bearer <token>`: the credential is the next word.
            let word = String::from_utf8_lossy(&bytes[vstart..end]).to_ascii_lowercase();
            if AUTH_SCHEMES.contains(&word.as_str())
                && matches!(bytes.get(end), Some(b' ' | b'\t'))
                && bytes.get(end + 1).is_some_and(|c| !is_space(*c))
            {
                end = unquoted_value_end(bytes, end + 1, query, quotes, false);
            }
            (vstart, end, end)
        }
    }
}

/// `key=value`, `key: value`, `key="quoted value"`, JSON `"key": "value"` and query
/// parameters (`?key=value&`) with a secret key.
///
/// An unquoted value runs to the next whitespace; a closing `,` `;` `)` `]` `}` or quote
/// ends it only when followed by whitespace, the end of the text or another such character.
/// Shell quoting inside it is honored ([`unquoted_value_end`]). After `?` or `&`, or after
/// `;` inside a URL query (query parameters), `&` and `#` also end it. A quoted value is the
/// text between the quotes (to the end of the line when unclosed), or the whole shell word
/// when more of it follows the closing quote (`'a b'"c d"`).
///
/// Also `key = value` (spaces around `=`), `make` assignments (`KEY:=value`, `KEY::=value`,
/// `KEY+=value`, `KEY?=value`, spaces allowed) and a JSON value on the line after its key.
fn redact_key_values(s: &str, n: &mut u64) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut last = 0usize;
    let mut quotes = QuoteSearch::new(true);
    // The last whitespace and `?` before `context` (advanced on demand, so the pass stays
    // linear).
    let mut context = 0usize;
    let mut last_space: Option<usize> = None;
    let mut last_query: Option<usize> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if b != b'=' && b != b':' {
            i += 1;
            continue;
        }
        // Separator: `=`, or `:` followed by spaces/tabs (`key: value`), or `:` after a
        // quoted key (`"key": value`). An `=` may be part of a `make` assignment operator
        // (`:=`, `::=`, `+=`, `?=`) or have spaces around it (`key = value`).
        let mut vstart = i + 1;
        if b == b':' {
            while matches!(bytes.get(vstart), Some(b' ' | b'\t')) {
                vstart += 1;
            }
        }
        let mut ke = i;
        let mut assignment_op = false;
        if b == b'=' {
            while ke > 0 && i - ke < 2 && matches!(bytes[ke - 1], b':' | b'+' | b'?') {
                ke -= 1;
            }
            let mut spaced = ke;
            while spaced > 0 && matches!(bytes[spaced - 1], b' ' | b'\t') {
                spaced -= 1;
            }
            if spaced < ke
                && spaced > 0
                && is_key_char(bytes[spaced - 1])
                && bytes.get(i + 1) != Some(&b'=')
            {
                ke = spaced;
            }
            if ke < i {
                assignment_op = true;
                while matches!(bytes.get(vstart), Some(b' ' | b'\t')) {
                    vstart += 1;
                }
            }
        }
        // Unquoted key: the run of [A-Za-z0-9_.-] before the separator.
        let mut ks = ke;
        while ks > 0 && is_key_char(bytes[ks - 1]) {
            ks -= 1;
        }
        let mut key = &s[ks..ke];
        let mut query = !assignment_op
            && ks > 0
            && match bytes[ks - 1] {
                b'?' | b'&' => true,
                // `;` separates query parameters only inside a URL query (a `?` since the
                // last whitespace); otherwise it is a shell command separator
                // (`cd /srv;PGPASSWORD=…`).
                b';' => {
                    while context < ks {
                        if is_space(bytes[context]) {
                            last_space = Some(context);
                        } else if bytes[context] == b'?' {
                            last_query = Some(context);
                        }
                        context += 1;
                    }
                    last_query.is_some_and(|q| last_space.is_none_or(|w| q > w))
                }
                _ => false,
            };
        let mut json_key = false;
        if b == b':' && key.is_empty() {
            // Quoted key: `"key":` / `'key' :`.
            let mut ke = i;
            while ke > 0 && matches!(bytes[ke - 1], b' ' | b'\t') {
                ke -= 1;
            }
            if ke > 0 && matches!(bytes[ke - 1], b'"' | b'\'') {
                let q = bytes[ke - 1];
                let mut qs = ke - 1;
                while qs > 0 && is_key_char(bytes[qs - 1]) {
                    qs -= 1;
                }
                if qs > 0 && bytes[qs - 1] == q {
                    key = &s[qs..ke - 1];
                    query = false;
                    json_key = true;
                    // Pretty-printed JSON may break the line after the colon.
                    while matches!(bytes.get(vstart), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                        vstart += 1;
                    }
                }
            }
        } else if b == b':' && vstart == i + 1 && !matches!(bytes.get(vstart), Some(b'"' | b'\'')) {
            // `a:b` without a space is not a key-value separator (URLs, times, paths), but
            // `key:"value"` (a script's object literal) is.
            i += 1;
            continue;
        }
        // Under a JSON key, an object or array is not a scalar value.
        let structured = json_key && matches!(bytes.get(vstart), Some(b'{' | b'['));
        if key.is_empty() || structured || !is_secret_key(key) {
            i += 1;
            continue;
        }
        let (start, end, resume) = secret_value_span(bytes, vstart, query, &mut quotes);
        let value = &s[start..end];
        if !value.is_empty() && value != MARK {
            out.push_str(&s[last..start]);
            out.push_str(MARK);
            *n += 1;
            last = end;
        }
        i = resume.max(i + 1);
    }
    out.push_str(&s[last..]);
    out
}

fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

/// Known credential prefixes with the minimum total token length.
const TOKEN_PREFIXES: &[(&str, usize)] = &[
    ("ghp_", 24),
    ("gho_", 24),
    ("ghu_", 24),
    ("ghs_", 24),
    ("ghr_", 24),
    ("github_pat_", 30),
    ("glpat-", 20),
    ("xoxb-", 15),
    ("xoxp-", 15),
    ("xoxa-", 15),
    ("xoxs-", 15),
    ("sk-", 23),
    ("AKIA", 20),
    ("ASIA", 20),
    ("eyJ", 30),
];

/// The token shape of `tok` (which starts with `prefix`) is plausible, ignoring length.
fn token_shape_ok(prefix: &str, tok: &str) -> bool {
    match prefix {
        "eyJ" => tok.matches('.').count() >= 2,
        "AKIA" | "ASIA" => tok
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()),
        _ => true,
    }
}

/// Well-known credential shapes.
fn redact_token_shapes(s: &str, n: &mut u64) -> String {
    let mut work = 0usize;
    redact_token_shapes_counted(s, n, &mut work)
}

/// [`redact_token_shapes`], counting the bytes visited while finding token ends in `work`.
/// Every start position inside one `[A-Za-z0-9_.-]` run shares that run's end, so the end is
/// computed once per run and the pass stays linear (a run like `AKIA.AKIA.…` used to be
/// rescanned to its end at every `.`).
fn redact_token_shapes_counted(s: &str, n: &mut u64, work: &mut usize) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut last = 0usize;
    let mut run_end = 0usize;
    while i < bytes.len() {
        let at_boundary = i == 0 || !is_token_char(bytes[i - 1]);
        // Compare bytes: `i` may sit inside a multi-byte character. A match starts with an
        // ASCII byte, so a matched `i` (and the ASCII-only token end) are char boundaries.
        if at_boundary
            && let Some((prefix, min)) = TOKEN_PREFIXES
                .iter()
                .find(|(p, _)| bytes[i..].starts_with(p.as_bytes()))
        {
            if i >= run_end {
                run_end = i;
                while run_end < bytes.len()
                    && (is_token_char(bytes[run_end]) || bytes[run_end] == b'.')
                {
                    run_end += 1;
                    *work += 1;
                }
            }
            let end = run_end;
            let tok = &s[i..end];
            if tok.len() >= *min && token_shape_ok(prefix, tok) {
                out.push_str(&s[last..i]);
                out.push_str(MARK);
                *n += 1;
                last = end;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&s[last..]);
    out
}

/// Tail rules for text that was cut short. Only the end of the text can hold a secret
/// whose recognizable ending (`@host`, full token length) was cut away:
///
/// * a URL that runs into the cut with `user:` in its authority and no `@` after it, or
///   whose text after its last `@` also runs into the cut (no `/`, `?` or `#`: the cut may
///   have hit a password holding an unencoded `@`): everything after that `:` is replaced
///   (`https://alice:sec…` → `https://alice:[REDACTED]`, `https://alice:pa@ss…` too);
/// * a known token prefix (at a token boundary) whose `[A-Za-z0-9_.-]` run reaches the cut
///   is replaced whatever its length.
fn redact_cut_tail(s: &str, n: &mut u64) -> String {
    let bytes = s.as_bytes();
    // URL tail.
    if let Some(p) = s.rfind("://") {
        let tail_start = p + 3;
        let tail = &bytes[tail_start..];
        // With an `@`, the text after the last one must run into the cut too (no `/`, `?`
        // or `#`): the cut may have hit a password holding an unencoded `@`
        // (`https://alice:pa@ss…`), and the `user:` must come before that `@`.
        let last_at = tail.iter().rposition(|c| *c == b'@');
        let at_ok =
            last_at.is_none_or(|a| !tail[a..].iter().any(|c| matches!(c, b'/' | b'?' | b'#')));
        let runs_to_cut = at_ok
            && !tail
                .iter()
                .any(|c| matches!(c, b'"' | b'\'') || is_space(*c));
        if runs_to_cut
            && let Some(colon) = tail.iter().position(|c| *c == b':')
            && last_at.is_none_or(|a| colon < a)
        {
            let user = &tail[..colon];
            let value = &s[tail_start + colon + 1..];
            // `host:8080/…` is a port followed by a path, not a password.
            let digits = value.bytes().take_while(u8::is_ascii_digit).count();
            let is_port =
                digits > 0 && matches!(value.as_bytes().get(digits), Some(b'/' | b'?' | b'#'));
            if !user
                .iter()
                .any(|c| matches!(c, b'/' | b'?' | b'#' | b'[' | b']'))
                && !is_port
                && !value.is_empty()
                && value != MARK
            {
                *n += 1;
                return format!("{}{MARK}", &s[..tail_start + colon + 1]);
            }
        }
    }
    // Token tail: the last [A-Za-z0-9_.-] run, if it reaches the end.
    let mut run_start = bytes.len();
    while run_start > 0 && (is_token_char(bytes[run_start - 1]) || bytes[run_start - 1] == b'.') {
        run_start -= 1;
    }
    let mut i = run_start;
    while i < bytes.len() {
        let at_boundary = i == run_start || !is_token_char(bytes[i - 1]);
        if at_boundary
            && let Some((prefix, _)) = TOKEN_PREFIXES
                .iter()
                .find(|(p, _)| bytes[i..].starts_with(p.as_bytes()))
        {
            let tok = &s[i..];
            // A cut JWT may have lost its dots; AWS key IDs keep their alphabet.
            let shape_ok = *prefix == "eyJ" || token_shape_ok(prefix, tok);
            if tok.len() > prefix.len() && shape_ok {
                *n += 1;
                return format!("{}{MARK}", &s[..i]);
            }
        }
        i += 1;
    }
    s.to_string()
}

/// Replaces the user-name component of `/home/<user>` and `/Users/<user>` path prefixes in
/// `s` with `[USER]` (the same rule `--redact-home` applies before persistence). For text
/// that is assembled after import, such as a path the runtime joins from a recorded
/// directory and a relative name. Returns `None` when nothing changed.
pub fn redact_home_paths(s: &str) -> Option<String> {
    let mut n = 0;
    let out = redact_home(s, &mut n);
    (n > 0).then_some(out)
}

/// `/home/<user>/…` and `/Users/<user>/…` → `[USER]`.
fn redact_home(s: &str, n: &mut u64) -> String {
    let mut count = 0;
    let out = redact_home_bytes(s.as_bytes(), &mut count);
    if count == 0 {
        return s.to_string();
    }
    // Replacements start after an ASCII `/` and end before an ASCII delimiter or at the
    // end, so the result is valid UTF-8 whenever the input is.
    match String::from_utf8(out) {
        Ok(v) => {
            *n += count;
            v
        }
        Err(_) => s.to_string(),
    }
}

/// Length of a `/home/` or `/Users/` prefix at the start of `s`.
fn home_prefix_len(s: &[u8]) -> Option<usize> {
    [&b"/home/"[..], &b"/Users/"[..]]
        .iter()
        .find(|p| s.starts_with(p))
        .map(|p| p.len())
}

/// Byte-level `--redact-home` rule. After `/home/` or `/Users/`, the path is walked
/// component by component (a component ends at `/`, `"`, whitespace or the end; the path at
/// `"`, whitespace or the end), the way lexical normalization reads it: empty and `.`
/// components are skipped, and every ordinary component that names an entry directly under
/// the prefix directory becomes `[USER]` (`/home/./alice` and `/home//alice` too, and both
/// names in `/home/alice/../bob`). A `..` at the prefix level leaves it (`/home/../etc` is
/// kept), and a `home/` or `Users/` component inside the path starts a new prefix. Only
/// ordinary components are replaced, so the path keeps its lexical meaning. Works on
/// non-UTF-8 paths too.
fn redact_home_bytes(s: &[u8], n: &mut u64) -> Vec<u8> {
    const USER: &[u8] = b"[USER]";
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        let Some(prefix) = home_prefix_len(&s[i..]) else {
            out.push(s[i]);
            i += 1;
            continue;
        };
        out.extend_from_slice(&s[i..i + prefix]);
        let mut pos = i + prefix;
        // Depth below the prefix directory: at 0, the next ordinary component is a user.
        let mut depth = 0usize;
        loop {
            let end = s[pos..]
                .iter()
                .position(|c| matches!(c, b'/' | b'"') || is_space(*c))
                .map_or(s.len(), |p| pos + p);
            let comp = &s[pos..end];
            let mut left = false;
            match comp {
                b"" | b"." => out.extend_from_slice(comp),
                b".." => {
                    out.extend_from_slice(comp);
                    if depth == 0 {
                        left = true;
                    } else {
                        depth -= 1;
                    }
                }
                _ => {
                    if depth == 0 && comp != USER {
                        out.extend_from_slice(USER);
                        *n += 1;
                    } else {
                        out.extend_from_slice(comp);
                    }
                    depth += 1;
                    if s.get(end) == Some(&b'/') && matches!(comp, b"home" | b"Users") {
                        depth = 0;
                    }
                }
            }
            pos = end;
            if left || s.get(pos) != Some(&b'/') {
                break;
            }
            out.push(b'/');
            pos += 1;
        }
        i = pos;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;

    const SECRET: &str = "RUNFOIL_DUMMY_SECRET_7f3a9c";
    const M: &str = "RUNFOIL_DUMMY_SECRET_FIX_1";

    fn red(s: &str) -> String {
        Redactor::new(RedactionPolicy::default())
            .redact_text(s)
            .unwrap_or_else(|| s.to_string())
    }

    fn red_cut(s: &str) -> String {
        Redactor::new(RedactionPolicy::default())
            .redact_truncated_text(s)
            .unwrap_or_else(|| s.to_string())
    }

    fn argv(items: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = items.iter().map(|s| s.to_string()).collect();
        Redactor::new(RedactionPolicy::default()).redact_argv(&mut v);
        v
    }

    /// Redacts `items` as the argv array of an `execve` event and returns the elements.
    fn execve_argv(items: &[&str]) -> Vec<Arg> {
        let mut e = ev(
            "execve",
            vec![
                s(items.first().copied().unwrap_or("")),
                Arg::Array {
                    v: items.iter().map(|i| s(i)).collect(),
                    truncated: false,
                },
                Arg::Array {
                    v: vec![],
                    truncated: false,
                },
            ],
        );
        Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
        match &e.args[1] {
            Arg::Array { v, .. } => v.clone(),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn strs(args: &[Arg]) -> Vec<String> {
        args.iter()
            .map(|a| match a {
                Arg::Str { v, .. } => v.clone(),
                other => format!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn key_value_and_options() {
        assert!(!red(&format!("--password={SECRET}")).contains(SECRET));
        assert!(!red(&format!("DB_PASSWORD={SECRET}")).contains(SECRET));
        assert!(!red(&format!("api_key: {SECRET}")).contains(SECRET));
        assert!(!red(&format!("x?a=1&access_token={SECRET}&b=2")).contains(SECRET));
        assert_eq!(
            red(&format!("x?a=1&access_token={SECRET}&b=2")),
            "x?a=1&access_token=[REDACTED]&b=2"
        );
        assert_eq!(red("--keyboard=us"), "--keyboard=us");
        assert_eq!(red("/etc/app.conf"), "/etc/app.conf");
        assert_eq!(red("signal=9"), "signal=9");
        assert_eq!(red("time 12:30:00"), "time 12:30:00");
        assert_eq!(red("token:abc"), "token:abc");
        assert_eq!(red("password="), "password=");
    }

    #[test]
    fn urls_and_headers() {
        let r = red(&format!("https://alice:{SECRET}@example.invalid/x"));
        assert_eq!(r, "https://alice:[REDACTED]@example.invalid/x");
        assert!(!red(&format!("Authorization: Bearer {SECRET}")).contains(SECRET));
        assert!(!red(&format!("cookie: sid={SECRET}")).contains(SECRET));
        assert_eq!(
            red("https://example.invalid/path"),
            "https://example.invalid/path"
        );
        assert_eq!(
            red(&format!("https://{SECRET}@example.invalid/")),
            "https://[REDACTED]@example.invalid/"
        );
        assert_eq!(
            red(&format!("redis://:{SECRET}@cache")),
            "redis://:[REDACTED]@cache"
        );
    }

    #[test]
    fn token_shapes() {
        assert!(!red("token ghp_0123456789abcdefghij0123456789").contains("ghp_0123"));
        assert!(!red("AKIAABCDEFGHIJKLMNOP").contains("AKIAABCD"));
        assert_eq!(red("sk-short"), "sk-short");
        assert!(!red("-----BEGIN RSA PRIVATE KEY-----abc").contains("abc"));
        let jwt = [
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiIxIn0",
            "c2lnbmF0dXJlX2hlcmU",
        ]
        .join(".");
        assert_eq!(red(&format!("x {jwt} y")), "x [REDACTED] y");
    }

    /// RI-8: the token-shape pass visits each byte of a `[token|.]` run once while finding
    /// token ends, so `AKIA.AKIA.…` is linear (it used to rescan to the end at every `.`).
    #[test]
    fn token_shape_scan_is_linear() {
        let text = "AKIA.".repeat(819);
        let mut n = 0;
        let mut work = 0;
        let out = redact_token_shapes_counted(&text, &mut n, &mut work);
        assert_eq!(out, text);
        assert_eq!(n, 0);
        assert!(work <= text.len(), "work {work} for {} bytes", text.len());
        // A quadratic scan would visit about len^2 / 10 = 1.7 million bytes here.
        let tok = "ghp_0123456789abcdefghijklmn";
        let mixed = format!("AKIA.{tok}");
        let mut n = 0;
        let mut work = 0;
        let out = redact_token_shapes_counted(&mixed, &mut n, &mut work);
        assert_eq!(out, "AKIA.[REDACTED]");
        assert_eq!(n, 1);
        // Many runs: still one visit per byte.
        let many = format!("{} ", "AKIA.".repeat(50)).repeat(40);
        let mut work = 0;
        redact_token_shapes_counted(&many, &mut 0, &mut work);
        assert!(work <= many.len());
    }

    #[test]
    fn split_argv() {
        let v = argv(&["app", "--password", SECRET, "--verbose"]);
        assert_eq!(v, vec!["app", "--password", MARK, "--verbose"]);
    }

    /// RP-2: a whole `--opt=VALUE` / `KEY=VALUE` argv element is a secret value, whatever
    /// characters it contains or starts with.
    #[test]
    fn whole_element_argv_secrets() {
        let cases = [
            ("--password=.#", "--password="),
            ("--password=.&", "--password="),
            ("--passphrase=correct horse ", "--passphrase="),
            ("--token=ab;", "--token="),
            ("--api-key=ab,", "--api-key="),
            ("--secret=ab'", "--secret="),
            ("PGPASSWORD=pa ss#", "PGPASSWORD="),
            ("--password=#", "--password="),
            ("DB_PASSWORD=&", "DB_PASSWORD="),
            ("--password=\"", "--password="),
            ("--password= ", "--password="),
            (
                "-Djavax.net.ssl.keyStorePassword=",
                "-Djavax.net.ssl.keyStorePassword=",
            ),
        ];
        let items: Vec<String> = cases.iter().map(|(v, _)| format!("{v}{M}")).collect();
        let mut all = vec!["app".to_string()];
        all.extend(items.iter().cloned());
        let refs: Vec<&str> = all.iter().map(String::as_str).collect();
        let out = argv(&refs);
        let out_ev = strs(&execve_argv(&refs));
        for (i, (_, key)) in cases.iter().enumerate() {
            assert_eq!(out[i + 1], format!("{key}{MARK}"), "{:?}", cases[i]);
            assert_eq!(out_ev[i + 1], format!("{key}{MARK}"), "{:?}", cases[i]);
        }
        assert!(!out.concat().contains(M));
        // Non-secret keys and URL-shaped elements keep their text rules.
        assert_eq!(argv(&["app", "--name=a#b"]), vec!["app", "--name=a#b"]);
        assert_eq!(
            argv(&["app", &format!("https://h/x?token={M}&a=1")]),
            vec!["app", "https://h/x?token=[REDACTED]&a=1"]
        );
        assert_eq!(
            argv(&["helm", "--set", &format!("db.password={M}")]),
            vec!["helm", "--set", "db.password=[REDACTED]"]
        );
        // Empty values stay as they are.
        assert_eq!(argv(&["app", "--password="]), vec!["app", "--password="]);
    }

    /// RP-2 in free text (for example `sh -c` scripts): unquoted values run to whitespace,
    /// quoted values to the closing quote, and a value may start with a delimiter.
    #[test]
    fn free_text_values_with_delimiters() {
        for text in [
            format!("mysql --password=Xk9#{M} db"),
            format!("x --password=-&{M} y"),
            format!("DB_PASSWORD=&{M} ./run"),
            format!("app --password=#{M}"),
            format!("app --api-key=ab,{M} --x"),
            format!("app --secret=ab'{M}' --x"),
            format!("PGPASSWORD='p w#{M}' psql"),
            format!("PGPASSWORD=\"p \\\"w {M}\" psql"),
            format!("token: \"a b {M}\""),
            format!("password=\"unclosed {M}"),
            format!("{{key=0x1, token={M}, flags=0}}"),
            format!("authorization=Bearer {M}"),
            format!("token: Basic {M}"),
        ] {
            let out = red(&text);
            assert!(!out.contains(M), "{text:?} -> {out:?}");
        }
        assert_eq!(
            red(&format!("{{key=0x1, token={M}, flags=0}}")),
            "{key=[REDACTED], token=[REDACTED], flags=0}"
        );
        assert_eq!(
            red(&format!("PGPASSWORD='p w' psql -c 'select {M}'")),
            format!("PGPASSWORD='[REDACTED]' psql -c 'select {M}'")
        );
        assert_eq!(
            red(&format!("\"https://h/?token={M}\" next")),
            "\"https://h/?token=[REDACTED]\" next"
        );
        assert_eq!(red("q?token=&x=1"), "q?token=&x=1");
        // An unclosed quote ends at the end of its line.
        assert_eq!(
            red(&format!("password=\"{M}\nnext line")),
            "password=\"[REDACTED]\nnext line"
        );
    }

    /// RP-8: JSON- and YAML-style quoted keys.
    #[test]
    fn json_quoted_keys() {
        assert_eq!(
            red(&format!("{{\"user\":\"a\",\"password\":\"{M}\"}}")),
            "{\"user\":\"a\",\"password\":\"[REDACTED]\"}"
        );
        assert_eq!(
            red(&format!("{{\"token\": \"{M}\", \"n\": 1}}")),
            "{\"token\": \"[REDACTED]\", \"n\": 1}"
        );
        assert_eq!(
            red(&format!("{{'api_key' : '{M}'}}")),
            "{'api_key' : '[REDACTED]'}"
        );
        assert_eq!(
            red(&format!("{{\"pin_secret\": {M}, \"x\": 1}}")),
            "{\"pin_secret\": [REDACTED], \"x\": 1}"
        );
        // Objects and arrays under a secret-looking key are not values.
        assert_eq!(
            red("{\"keys\": [1], \"session\": {\"id\": 1}}"),
            "{\"keys\": [1], \"session\": {\"id\": 1}}"
        );
        assert_eq!(red("{\"user\":\"a\"}"), "{\"user\":\"a\"}");
        assert_eq!(
            red(&format!("node -e 'f({{token:\"{M}\"}})'")),
            "node -e 'f({token:\"[REDACTED]\"})'"
        );
        assert_eq!(red("token=[abc] x"), "token=[REDACTED]] x");
    }

    /// RP-3: every header line is redacted, not only the first header of the string.
    #[test]
    fn every_header_line() {
        for text in [
            format!("curl -H 'Authorization: Bearer A' u1\ncurl -H 'Authorization: Bearer {M}' u2"),
            format!("Cookie: a=1\nAuthorization: Bearer {M}"),
            format!("Authorization:\nProxy-Authorization: Basic {M}"),
            format!("Authorization: [REDACTED]\r\nX-Api-Key: {M}"),
            format!("a\nb\nPrivate-Token: {M}\n"),
        ] {
            let out = red(&text);
            assert!(!out.contains(M), "{text:?} -> {out:?}");
        }
        assert_eq!(
            red(&format!(
                "Authorization:\nProxy-Authorization: Basic {M}\nnext"
            )),
            "Authorization:\nProxy-Authorization: [REDACTED]\nnext"
        );
        assert_eq!(
            red(&format!("A: 1\r\nCookie: {M}\r\n")),
            "A: 1\r\nCookie: [REDACTED]\r\n"
        );
    }

    /// RP-8: program-specific credential options; ordinary `-p` uses stay untouched.
    #[test]
    fn program_specific_credential_options() {
        let p = format!("-p{M}");
        for prog in ["mysql", "/usr/bin/mysqldump", "mysqladmin", "mariadb"] {
            assert_eq!(
                argv(&[prog, "-u", "root", &p, "db"]),
                vec![prog, "-u", "root", "-p[REDACTED]", "db"]
            );
        }
        // A bare `-p` prompts: the next argument is the database, not a password.
        assert_eq!(
            argv(&["mysql", "-u", "root", "-p", "db"]),
            vec!["mysql", "-u", "root", "-p", "db"]
        );
        assert_eq!(
            argv(&["sshpass", "-p", M, "ssh", "-p", "22", "host"]),
            vec!["sshpass", "-p", MARK, "ssh", "-p", "22", "host"]
        );
        assert_eq!(
            argv(&["sshpass", &p, "ssh", "host"]),
            vec!["sshpass", "-p[REDACTED]", "ssh", "host"]
        );
        assert_eq!(
            argv(&["redis-cli", "-h", "db", "-a", M]),
            vec!["redis-cli", "-h", "db", "-a", MARK]
        );
        let up = format!("alice:{M}");
        assert_eq!(
            argv(&["curl", "-u", &up, "https://h/"]),
            vec!["curl", "-u", "alice:[REDACTED]", "https://h/"]
        );
        assert_eq!(
            argv(&["curl", &format!("-u{up}"), "--proxy-user", &up]),
            vec![
                "curl",
                "-ualice:[REDACTED]",
                "--proxy-user",
                "alice:[REDACTED]"
            ]
        );
        assert_eq!(
            argv(&[
                "curl",
                "--user",
                &up,
                "-U",
                &up,
                "-E",
                &format!("c.pem:{M}")
            ]),
            vec![
                "curl",
                "--user",
                "alice:[REDACTED]",
                "-U",
                "alice:[REDACTED]",
                "-E",
                "c.pem:[REDACTED]"
            ]
        );
        assert_eq!(
            argv(&["curl", &format!("--user={up}"), "-u", "alice"]),
            vec!["curl", "--user=alice:[REDACTED]", "-u", "alice"]
        );
        assert_eq!(
            argv(&[
                "wget",
                &format!("--user={up}"),
                "--http-user",
                &up,
                "-U",
                "a:b"
            ]),
            vec![
                "wget",
                "--user=alice:[REDACTED]",
                "--http-user",
                "alice:[REDACTED]",
                "-U",
                "a:b"
            ]
        );
        assert_eq!(
            argv(&["curl", "--oauth2-bearer", M]),
            vec!["curl", "--oauth2-bearer", MARK]
        );
        assert_eq!(
            argv(&["redis-cli", "--pass", M, "--askpass"]),
            vec!["redis-cli", "--pass", MARK, "--askpass"]
        );
        assert_eq!(
            argv(&["sudo", "-u", "admin", "mysql", &p]),
            vec!["sudo", "-u", "admin", "mysql", "-p[REDACTED]"]
        );
        // Untouched: ordinary short options of other programs.
        for v in [
            vec!["mkdir", "-p", "/tmp/a/b"],
            vec!["ssh", "-p", "22", "host"],
            vec!["cp", "-pr", "a", "b"],
            vec!["docker", "run", "--user", "1000:1000", "img"],
            vec!["app", "--bypass", "cache", "--compass", "x"],
            vec!["wget", "-U", "Mozilla/5.0 (X11; rv:109.0)", "https://h/"],
        ] {
            assert_eq!(argv(&v), v);
        }
        // The same rules apply to execve argv arrays in events.
        let out = strs(&execve_argv(&["sshpass", "-p", M, "ssh", "-p", "22", "h"]));
        assert_eq!(out, vec!["sshpass", "-p", MARK, "ssh", "-p", "22", "h"]);
        let out = strs(&execve_argv(&["curl", "-u", &up]));
        assert_eq!(out, vec!["curl", "-u", "alice:[REDACTED]"]);
    }

    /// Non-UTF-8 argv elements: a secret value is removed, a readable prefix is kept.
    #[test]
    fn bytes_argv_elements() {
        let mut e = ev(
            "execve",
            vec![
                s("/usr/bin/app"),
                Arg::Array {
                    v: vec![
                        s("app"),
                        s("--password"),
                        Arg::Bytes {
                            hex: crate::digest::hex(b"ab\xffcd"),
                            truncated: false,
                        },
                        Arg::Bytes {
                            hex: crate::digest::hex(b"--token=x\xfey"),
                            truncated: false,
                        },
                        s("mysql"),
                        Arg::Bytes {
                            hex: crate::digest::hex(b"-p\xfe\xff"),
                            truncated: true,
                        },
                        Arg::Omitted { note: None },
                    ],
                    truncated: false,
                },
            ],
        );
        let mut r = Redactor::new(RedactionPolicy::default());
        r.redact_event(&mut e);
        let Arg::Array { v, .. } = &e.args[1] else {
            panic!("argv")
        };
        assert_eq!(
            v[2],
            Arg::Redacted {
                reason: "argv_secret".into(),
                len: None
            }
        );
        assert_eq!(
            v[3],
            Arg::Str {
                v: "--token=[REDACTED]".into(),
                truncated: false
            }
        );
        assert_eq!(
            v[5],
            Arg::Str {
                v: "-p[REDACTED]".into(),
                truncated: true
            }
        );
        assert_eq!(r.count(), 3);
        assert!(e.redacted);
        // An element whose hex does not decode is not a value for a pending option.
        let mut e = ev(
            "execve",
            vec![
                s("/usr/bin/app"),
                arr(vec![
                    s("app"),
                    s("--password"),
                    Arg::Bytes {
                        hex: "abc".into(),
                        truncated: false,
                    },
                    s("positional"),
                ]),
            ],
        );
        Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
        let Arg::Array { v, .. } = &e.args[1] else {
            panic!("argv")
        };
        assert_eq!(v[3], s("positional"));
    }

    /// RP-9: in a string marked truncated, a URL cut before `@` and a token prefix cut
    /// below its minimum length leave no partial secret.
    #[test]
    fn truncated_tails() {
        assert_eq!(
            red_cut("https://alice:RUNFOIL_DUMMY_SECRET_REVI"),
            "https://alice:[REDACTED]"
        );
        assert_eq!(
            red_cut("git clone postgres://app:pa#xyz"),
            "git clone postgres://app:[REDACTED]"
        );
        assert_eq!(red_cut("auth ghp_0123456789"), "auth [REDACTED]");
        assert_eq!(red_cut("x eyJhbGciOiJIUzI1NiJ9.eyJz"), "x [REDACTED]");
        assert_eq!(red_cut("id AKIAABC"), "id [REDACTED]");
        assert_eq!(red_cut(&format!("password=\"{M}")), "password=\"[REDACTED]");
        // Without the truncation flag the same text is kept (no '@', short token).
        assert_eq!(
            red("https://alice:RUNFOIL_DUMMY_SECRET_REVI"),
            "https://alice:RUNFOIL_DUMMY_SECRET_REVI"
        );
        assert_eq!(red("auth ghp_0123456789"), "auth ghp_0123456789");
        // Not a cut credential: a port, a URL that ended before the cut, plain words.
        for kept in [
            "https://host:8080/path/to/thing",
            "see https://host/a then more words",
            "https://host",
            "https://[::1",
            "plain text that was cut",
            "AKIA.lower",
        ] {
            assert_eq!(red_cut(kept), kept);
        }
        // Idempotent.
        let once = red_cut("https://alice:sec");
        assert_eq!(
            Redactor::new(RedactionPolicy::default()).redact_truncated_text(&once),
            None
        );
        // Events: the parser's truncated flag selects the tail rules.
        let mut e = ev(
            "execve",
            vec![
                s("/usr/bin/git"),
                Arg::Array {
                    v: vec![
                        s("git"),
                        s("clone"),
                        Arg::Str {
                            v: format!("https://u:{}", &M[..10]),
                            truncated: true,
                        },
                    ],
                    truncated: false,
                },
            ],
        );
        Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
        assert!(!serde_json::to_string(&e).unwrap().contains(&M[..10]));
        let mut e = ev(
            "openat",
            vec![
                Arg::Sym {
                    v: "AT_FDCWD".into(),
                },
                Arg::Bytes {
                    hex: crate::digest::hex(b"/x\xff ghp_0123"),
                    truncated: true,
                },
            ],
        );
        Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
        assert_eq!(
            e.args[1],
            Arg::Redacted {
                reason: "secret_pattern".into(),
                len: Some(12)
            }
        );
    }

    /// RP-9 for argument vectors: an element marked as cut gets the tail rules, the others
    /// do not, and the whole-element rules still apply to both.
    #[test]
    fn truncated_argv_elements() {
        let cut_url = format!("https://alice:{}", &M[..12]);
        let cut_tok = "ghp_0123456789".to_string();
        let mut v = vec![
            "git".to_string(),
            "clone".to_string(),
            cut_url.clone(),
            cut_tok.clone(),
            format!("--password=a#{M}"),
        ];
        let mut unmarked = v.clone();
        let mut r = Redactor::new(RedactionPolicy::default());
        assert!(r.redact_argv_marked(&mut v, &[false, false, true, true, true]));
        assert_eq!(
            v,
            vec![
                "git",
                "clone",
                "https://alice:[REDACTED]",
                "[REDACTED]",
                "--password=[REDACTED]"
            ]
        );
        assert_eq!(r.count(), 3);
        // Without marks (or with a short mark list) only the ordinary rules apply.
        let mut r = Redactor::new(RedactionPolicy::default());
        assert!(r.redact_argv_marked(&mut unmarked, &[false]));
        assert_eq!(unmarked[2], cut_url);
        assert_eq!(unmarked[3], cut_tok);
        assert_eq!(unmarked[4], "--password=[REDACTED]");
        // Idempotent.
        let again = v.clone();
        let mut r = Redactor::new(RedactionPolicy::default());
        assert!(!r.redact_argv_marked(&mut v, &[true; 5]));
        assert_eq!(v, again);
    }

    #[test]
    fn payload_syscall_names() {
        for name in ["read", "pread", "pwrite", "writev", "sendmmsg", "setxattr"] {
            assert!(is_payload_syscall(name), "{name}");
        }
        for name in ["openat", "execve", "close", ""] {
            assert!(!is_payload_syscall(name), "{name}");
        }
        for name in ["pread", "pwrite"] {
            let mut e = ev(
                name,
                vec![
                    Arg::Int { v: 3 },
                    s(M),
                    Arg::Int { v: 26 },
                    Arg::Int { v: 0 },
                ],
            );
            Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
            assert_eq!(
                e.args[1],
                Arg::Redacted {
                    reason: "payload".into(),
                    len: Some(M.len() as u64)
                },
                "{name}"
            );
        }
    }

    /// privacy-M3: URL user-info whose password holds an unencoded `#`, `?` or `/`.
    #[test]
    fn url_passwords_with_unencoded_delimiters() {
        assert_eq!(
            red(&format!("postgres://app:{M}#x@db.invalid/x")),
            "postgres://app:[REDACTED]@db.invalid/x"
        );
        assert_eq!(
            red(&format!("mysql://root:{M}?x@db/y")),
            "mysql://root:[REDACTED]@db/y"
        );
        assert_eq!(
            red(&format!("https://u:{M}/x@h/")),
            "https://u:[REDACTED]@h/"
        );
        assert_eq!(red("redis://:pa/ss@cache"), "redis://:[REDACTED]@cache");
        // Ports, IPv6 literals and URLs without user-info stay intact.
        for kept in [
            "https://host:8080/path?email=a@b.invalid",
            "http://[::1]:8080/a@b",
            "https://host/p@q",
            "https://host:8080/x then a@b",
        ] {
            assert_eq!(red(kept), kept);
        }
        // Several URLs in one long token stay linear and are each handled.
        let many = "x://a:/".repeat(2000);
        assert_eq!(red(&many), many);
    }

    fn ev(name: &str, args: Vec<Arg>) -> Event {
        Event {
            id: "e1".into(),
            seq: 1,
            source: vec![],
            task: 1,
            process: "p1".into(),
            timestamp: None,
            kind: EventKind::Syscall,
            family: Family::Other,
            name: name.into(),
            args,
            ret: None,
            outcome: Outcome::Completed,
            duration_us: None,
            parse: ParseQuality::Complete,
            confidence: Confidence::Verified,
            redacted: false,
            notes: vec![],
        }
    }

    fn s(v: &str) -> Arg {
        Arg::Str {
            v: v.into(),
            truncated: false,
        }
    }

    fn unnamed(fields: Vec<Arg>) -> Arg {
        Arg::Struct {
            v: fields.into_iter().map(|v| Field { k: None, v }).collect(),
            truncated: false,
        }
    }

    fn named(fields: Vec<(&str, Arg)>) -> Arg {
        Arg::Struct {
            v: fields
                .into_iter()
                .map(|(k, v)| Field {
                    k: Some(k.into()),
                    v,
                })
                .collect(),
            truncated: false,
        }
    }

    fn arr(v: Vec<Arg>) -> Arg {
        Arg::Array {
            v,
            truncated: false,
        }
    }

    #[test]
    fn event_policy() {
        let mut r = Redactor::new(RedactionPolicy::default());
        let mut e = ev(
            "write",
            vec![
                Arg::Int { v: 1 },
                s(&format!("token={SECRET}\n")),
                Arg::Int { v: 40 },
            ],
        );
        r.redact_event(&mut e);
        assert!(e.redacted);
        assert!(!serde_json::to_string(&e).unwrap().contains(SECRET));

        let mut e = ev(
            "execve",
            vec![
                s("/usr/bin/app"),
                arr(vec![s("app"), s("--token"), s(SECRET)]),
                arr(vec![s(&format!("API_TOKEN={SECRET}")), s("LANG=C")]),
            ],
        );
        r.redact_event(&mut e);
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains(SECRET));
        assert!(json.contains("API_TOKEN=[REDACTED]"));
        assert!(json.contains("/usr/bin/app"));

        // Destination addresses inside sendto's sockaddr survive payload redaction.
        let mut e = ev(
            "sendto",
            vec![
                Arg::Int { v: 3 },
                s(SECRET),
                Arg::Int { v: 5 },
                Arg::Int { v: 0 },
                named(vec![(
                    "sin_addr",
                    Arg::Call {
                        name: "inet_addr".into(),
                        args: vec![s("127.0.0.1")],
                    },
                )]),
            ],
        );
        r.redact_event(&mut e);
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains(SECRET));
        assert!(json.contains("127.0.0.1"));

        let mut e = ev(
            "writev",
            vec![
                Arg::Int { v: 3 },
                arr(vec![named(vec![
                    ("iov_base", s(SECRET)),
                    ("iov_len", Arg::Int { v: 27 }),
                ])]),
            ],
        );
        r.redact_event(&mut e);
        assert!(!serde_json::to_string(&e).unwrap().contains(SECRET));
    }

    /// privacy-M2: iovec elements printed without field names (`[{"data", 4}]`).
    #[test]
    fn unnamed_iovec_payloads() {
        let payload = Arg::Redacted {
            reason: "payload".into(),
            len: Some(M.len() as u64),
        };
        for name in [
            "readv",
            "writev",
            "preadv",
            "pwritev",
            "preadv2",
            "pwritev2",
            "process_vm_readv",
            "process_vm_writev",
            "vmsplice",
        ] {
            let mut e = ev(
                name,
                vec![
                    Arg::Int { v: 3 },
                    arr(vec![
                        unnamed(vec![s(M), Arg::Int { v: 26 }]),
                        unnamed(vec![Arg::Int { v: 0 }, s(M)]),
                    ]),
                    Arg::Int { v: 2 },
                ],
            );
            Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
            assert!(!serde_json::to_string(&e).unwrap().contains(M), "{name}");
            let Arg::Array { v, .. } = &e.args[1] else {
                panic!("{name}")
            };
            let Arg::Struct { v: f, .. } = &v[0] else {
                panic!("{name}")
            };
            assert_eq!(f[0].v, payload, "{name}");
            assert_eq!(f[1].v, Arg::Int { v: 26 }, "{name}");
        }
        // sendmsg / recvmsg: msg_iov=[{"data", 4}]; sendmmsg / recvmmsg nest it.
        for name in ["sendmsg", "recvmsg"] {
            let mut e = ev(
                name,
                vec![
                    Arg::Int { v: 3 },
                    named(vec![
                        ("msg_name", named(vec![("sun_path", s("/run/app.sock"))])),
                        (
                            "msg_iov",
                            arr(vec![unnamed(vec![s(M), Arg::Int { v: 26 }])]),
                        ),
                    ]),
                    Arg::Int { v: 0 },
                ],
            );
            Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
            let json = serde_json::to_string(&e).unwrap();
            assert!(!json.contains(M), "{name}");
            assert!(json.contains("/run/app.sock"), "{name}");
        }
        for name in ["sendmmsg", "recvmmsg"] {
            let hdr = named(vec![(
                "msg_iov",
                arr(vec![unnamed(vec![s(M), Arg::Int { v: 26 }])]),
            )]);
            let mut e = ev(
                name,
                vec![
                    Arg::Int { v: 3 },
                    arr(vec![named(vec![
                        ("msg_hdr", hdr),
                        ("msg_len", Arg::Int { v: 26 }),
                    ])]),
                ],
            );
            Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
            assert!(!serde_json::to_string(&e).unwrap().contains(M), "{name}");
            // An `mmsghdr` printed without field names wraps a named `msghdr`: the walk
            // continues inside the unnamed element.
            let inner = named(vec![(
                "msg_iov",
                arr(vec![unnamed(vec![s(M), Arg::Int { v: 26 }])]),
            )]);
            let mut e = ev(
                name,
                vec![
                    Arg::Int { v: 3 },
                    arr(vec![unnamed(vec![inner, Arg::Int { v: 26 }])]),
                ],
            );
            Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
            assert!(!serde_json::to_string(&e).unwrap().contains(M), "{name}");
        }
        // A buffer printed as an in/out pair inside an unnamed iovec element.
        let mut e = ev(
            "readv",
            vec![
                Arg::Int { v: 3 },
                arr(vec![unnamed(vec![
                    Arg::InOut {
                        before: Box::new(s("old")),
                        after: Box::new(s(M)),
                    },
                    Arg::Int { v: 26 },
                ])]),
            ],
        );
        Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
        assert!(!serde_json::to_string(&e).unwrap().contains(M));
        assert!(e.redacted);
        // Another syscall with an unnamed structure in an array keeps it.
        let mut e = ev(
            "poll",
            vec![arr(vec![unnamed(vec![s("kept"), Arg::Int { v: 1 }])])],
        );
        Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
        assert!(serde_json::to_string(&e).unwrap().contains("kept"));
        // With payload redaction off, iovecs are only pattern-redacted.
        let mut e = ev(
            "writev",
            vec![
                Arg::Int { v: 1 },
                arr(vec![unnamed(vec![s("hello"), Arg::Int { v: 5 }])]),
            ],
        );
        Redactor::new(RedactionPolicy {
            payloads: false,
            ..Default::default()
        })
        .redact_event(&mut e);
        assert!(serde_json::to_string(&e).unwrap().contains("hello"));
    }

    /// RP-8: extended attribute values are payloads.
    #[test]
    fn xattr_values_are_payloads() {
        for name in [
            "setxattr",
            "lsetxattr",
            "fsetxattr",
            "getxattr",
            "lgetxattr",
            "fgetxattr",
        ] {
            let mut e = ev(
                name,
                vec![
                    s("/tmp/f"),
                    s("user.note"),
                    s(M),
                    Arg::Int { v: 26 },
                    Arg::Int { v: 0 },
                ],
            );
            Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
            let json = serde_json::to_string(&e).unwrap();
            assert!(!json.contains(M), "{name}");
            assert!(json.contains("user.note"), "{name}");
        }
        let mut e = ev(
            "setxattrat",
            vec![
                Arg::Sym {
                    v: "AT_FDCWD".into(),
                },
                s("/tmp/f"),
                Arg::Int { v: 0 },
                s("user.note"),
                named(vec![
                    ("value", s(M)),
                    ("size", Arg::Int { v: 26 }),
                    ("flags", Arg::Int { v: 0 }),
                ]),
                Arg::Int { v: 24 },
            ],
        );
        Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
        assert!(!serde_json::to_string(&e).unwrap().contains(M));
    }

    /// Coverage of the remaining secret branches of the event walker.
    #[test]
    fn event_secret_branches() {
        let mut r = Redactor::new(RedactionPolicy::default());
        let mut e = ev(
            "ioctl",
            vec![
                Arg::Fd {
                    v: 3,
                    path: format!("/tmp/x?access_token={M}"),
                },
                named(vec![
                    ("password", s(M)),
                    ("key_len", Arg::Int { v: 4 }),
                    ("key", Arg::Hex { v: "0x1".into() }),
                    ("name", s(&format!("token={M}"))),
                ]),
                Arg::Call {
                    name: "f".into(),
                    args: vec![s(&format!("secret={M}"))],
                },
                Arg::InOut {
                    before: Box::new(s(&format!("token={M}"))),
                    after: Box::new(s("ok")),
                },
                Arg::Flags {
                    v: vec!["O_RDONLY".into(), format!("token={M}")],
                },
                Arg::Omitted {
                    note: Some(format!("token={M}")),
                },
                Arg::Expr {
                    v: format!("sk-{M}"),
                },
                Arg::Sym {
                    v: format!("token={M}"),
                },
                Arg::Num {
                    v: format!("token={M}"),
                },
                Arg::Bytes {
                    hex: crate::digest::hex(format!("\u{ff}token={M}").as_bytes())
                        .replacen("c3bf", "ff", 1),
                    truncated: false,
                },
                Arg::Bytes {
                    hex: "zz".into(),
                    truncated: false,
                },
                Arg::Omitted { note: None },
            ],
        );
        e.ret = Some(ReturnValue {
            raw: "3".into(),
            value: Some(3),
            errno: None,
            errno_text: None,
            fd_path: Some(format!("/tmp/y?token={M}")),
            annotation: Some(format!("session={M}")),
        });
        r.redact_event(&mut e);
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains(M), "{json}");
        assert!(json.contains("O_RDONLY"));
        assert!(json.contains("secret_field"));
        assert!(json.contains("secret_pattern"));
        assert!(json.contains("0x1"), "{json}");
        assert!(e.redacted);
        // Envp: values dropped, non-UTF-8 entries replaced, other shapes pattern-redacted.
        let mut e = ev(
            "execveat",
            vec![
                Arg::Int { v: 3 },
                s("app"),
                arr(vec![s("app")]),
                arr(vec![
                    s(&format!("A={M}")),
                    s("B=[REDACTED]"),
                    s(&format!("token: {M} odd")),
                    s(&format!("odd token={M}")),
                    Arg::Bytes {
                        hex: "ff".into(),
                        truncated: false,
                    },
                    Arg::Omitted {
                        note: Some("2 vars".into()),
                    },
                ]),
            ],
        );
        let before = r.count();
        r.redact_event(&mut e);
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains(M), "{json}");
        assert!(json.contains("env_value"));
        assert_eq!(r.count() - before, 4);
        // With environment redaction off, only the patterns apply.
        let mut off = Redactor::new(RedactionPolicy {
            env_values: false,
            ..Default::default()
        });
        let mut e = ev(
            "execve",
            vec![
                s("/bin/app"),
                arr(vec![s("app")]),
                arr(vec![s("LANG=C"), s(&format!("TOKEN={M}"))]),
            ],
        );
        off.redact_event(&mut e);
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("LANG=C"));
        assert!(!json.contains(M));
        // A non-array argv is pattern-redacted.
        let mut e = ev("execve", vec![s("/bin/app"), s(&format!("token={M}"))]);
        off.redact_event(&mut e);
        assert!(!serde_json::to_string(&e).unwrap().contains(M));
        // Nothing to redact: the event is not marked.
        let mut e = ev("close", vec![Arg::Int { v: 3 }]);
        off.redact_event(&mut e);
        assert!(!e.redacted);
        let info = off.info();
        assert_eq!(info.profile, REDACTION_PROFILE);
        assert!(!info.env_values && info.payloads && !info.home_paths);
        assert_eq!(info.redacted_values, off.count());
        assert!(!off.policy().env_values);
    }

    #[test]
    fn payload_positions_and_shapes() {
        let mut r = Redactor::new(RedactionPolicy::default());
        let mut e = ev(
            "msgsnd",
            vec![
                Arg::Int { v: 1 },
                unnamed(vec![Arg::Int { v: 1 }, s(M)]),
                Arg::Int { v: 26 },
            ],
        );
        r.redact_event(&mut e);
        assert!(!serde_json::to_string(&e).unwrap().contains(M));
        // A payload printed as an array, and an iovec array whose elements are not
        // structures.
        let mut e = ev(
            "write",
            vec![Arg::Int { v: 1 }, arr(vec![s(M), s(M)]), Arg::Int { v: 52 }],
        );
        r.redact_event(&mut e);
        assert!(!serde_json::to_string(&e).unwrap().contains(M));
        let mut e = ev(
            "readv",
            vec![
                Arg::Int { v: 3 },
                arr(vec![Arg::Hex { v: "0x1".into() }, s("token=abc")]),
            ],
        );
        r.redact_event(&mut e);
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("0x1") && !json.contains("abc"), "{json}");
        let mut e = ev(
            "read",
            vec![
                Arg::Int { v: 3 },
                Arg::InOut {
                    before: Box::new(Arg::Bytes {
                        hex: "ff00".into(),
                        truncated: false,
                    }),
                    after: Box::new(Arg::Expr { v: M.into() }),
                },
            ],
        );
        r.redact_event(&mut e);
        assert_eq!(
            e.args[1],
            Arg::InOut {
                before: Box::new(Arg::Redacted {
                    reason: "payload".into(),
                    len: Some(2)
                }),
                after: Box::new(Arg::Redacted {
                    reason: "payload".into(),
                    len: None
                }),
            }
        );
        let mut e = ev(
            "recvmsg",
            vec![
                Arg::Int { v: 3 },
                Arg::InOut {
                    before: Box::new(named(vec![("msg_control", s(M))])),
                    after: Box::new(arr(vec![named(vec![("iov_base", s(M))])])),
                },
            ],
        );
        r.redact_event(&mut e);
        assert!(!serde_json::to_string(&e).unwrap().contains(M));
    }

    #[test]
    fn home_paths_optional() {
        let mut off = Redactor::new(RedactionPolicy::default());
        assert_eq!(off.redact_text("/home/alice/.config/x"), None);
        let mut on = Redactor::new(RedactionPolicy {
            home_paths: true,
            ..Default::default()
        });
        assert_eq!(
            on.redact_text("/home/alice/.config/x").as_deref(),
            Some("/home/[USER]/.config/x")
        );
        assert_eq!(
            on.redact_text("/Users/bob").as_deref(),
            Some("/Users/[USER]")
        );
        assert_eq!(
            redact_home_paths("/home/alice/a /Users/bob/b").as_deref(),
            Some("/home/[USER]/a /Users/[USER]/b")
        );
        assert_eq!(redact_home_paths("/home/[USER]/a"), None);
        assert_eq!(
            redact_home_paths("/home/u'v/x\n/home/alice\tz").as_deref(),
            Some("/home/[USER]/x\n/home/[USER]\tz")
        );
        // An empty component is skipped: `x` is the user (privacy re-verification).
        assert_eq!(
            redact_home_paths("/home//x").as_deref(),
            Some("/home//[USER]")
        );
        assert_eq!(redact_home_paths("/home/ x"), None);
    }

    /// hunt-privacy 1, privacy-a 3, privacy-b 0: `.`, `..` and empty components after the
    /// home prefix are not user names. The rule walks the path lexically: the user is the
    /// component that names an entry of `/home` (or `/Users`), and no `.`/`..`/empty
    /// component is ever replaced, so the path keeps its meaning.
    #[test]
    fn home_paths_follow_lexical_components() {
        for (input, want) in [
            ("/home/./alice/x", Some("/home/./[USER]/x")),
            ("/home//alice/x", Some("/home//[USER]/x")),
            ("/home/.//./alice/x", Some("/home/.//./[USER]/x")),
            ("/Users/./bob", Some("/Users/./[USER]")),
            // `..` at the prefix level leaves `/home`: nothing is a user name.
            ("/home/../etc/shadow", None),
            ("/Users/../etc/app.conf", None),
            ("/home/..", None),
            ("/home/.", None),
            ("/home/", None),
            ("/home/../home/alice/x", Some("/home/../home/[USER]/x")),
            // `..` below the user directory: the walk follows it.
            (
                "/home/./alice/../../etc/app/app.conf",
                Some("/home/./[USER]/../../etc/app/app.conf"),
            ),
            ("/home/alice/../bob/x", Some("/home/[USER]/../[USER]/x")),
            (
                "/home/alice/x/../../bob",
                Some("/home/[USER]/x/../../[USER]"),
            ),
            ("/home/alice/./../bob", Some("/home/[USER]/./../[USER]")),
            ("/home/alice/x/../y", Some("/home/[USER]/x/../y")),
            // Several paths in one text, and a nested prefix.
            (
                "/home/alice/bin:/home/bob/bin",
                Some("/home/[USER]/bin:/home/[USER]/bin"),
            ),
            ("/home/alice/home/bob/x", Some("/home/[USER]/home/[USER]/x")),
            ("/Users/home/x", Some("/Users/[USER]/[USER]")),
            (
                "\"/home/./alice\" /home/../x",
                Some("\"/home/./[USER]\" /home/../x"),
            ),
        ] {
            assert_eq!(redact_home_paths(input).as_deref(), want, "{input:?}");
            if let Some(out) = want {
                assert_eq!(redact_home_paths(out), None, "idempotent: {out:?}");
                assert!(!out.contains("alice") && !out.contains("bob"), "{out:?}");
            }
        }
        // Through the redactor, on strings and non-UTF-8 byte strings.
        let policy = RedactionPolicy {
            home_paths: true,
            ..Default::default()
        };
        let mut e = ev(
            "openat",
            vec![
                s("/home/../etc/shadow"),
                s("/home/./rvuserdot/notes.txt"),
                Arg::Bytes {
                    hex: crate::digest::hex(b"/home//rvuserslash/x\xff"),
                    truncated: false,
                },
                Arg::Bytes {
                    hex: crate::digest::hex(b"/home/./rvuserdot/x\xff"),
                    truncated: false,
                },
            ],
        );
        Redactor::new(policy).redact_event(&mut e);
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains("rvuser"), "{json}");
        assert!(!json.contains(&crate::digest::hex(b"rvuser")), "{json}");
        assert_eq!(e.args[0], s("/home/../etc/shadow"));
        assert_eq!(e.args[1], s("/home/./[USER]/notes.txt"));
        assert_eq!(
            e.args[2],
            Arg::Bytes {
                hex: crate::digest::hex(b"/home//[USER]/x\xff"),
                truncated: false
            }
        );
    }

    /// hunt-privacy 2, privacy-b 4: the split, program-specific and `user:` credential
    /// forms inside a command string (`sh -c '…'`), also in live-capture argv.
    #[test]
    fn credential_options_inside_command_strings() {
        let m = M;
        for (script, want) in [
            (
                format!("deploy --password {m} --env prod"),
                "deploy --password [REDACTED] --env prod".to_string(),
            ),
            (
                format!("mysql -uroot -p{m} appdb"),
                "mysql -uroot -p[REDACTED] appdb".to_string(),
            ),
            (
                format!("curl -u alice:{m} https://h.invalid/"),
                "curl -u alice:[REDACTED] https://h.invalid/".to_string(),
            ),
            (
                format!("sshpass -p {m} ssh -p 22 h"),
                "sshpass -p [REDACTED] ssh -p 22 h".to_string(),
            ),
            (
                format!("redis-cli -a {m} ping"),
                "redis-cli -a [REDACTED] ping".to_string(),
            ),
            (
                format!("cd /srv && mysql -p'{m} x' db; ls -p"),
                "cd /srv && mysql -p[REDACTED] db; ls -p".to_string(),
            ),
            (
                format!("app --token \"a b {m}\" --x"),
                "app --token [REDACTED] --x".to_string(),
            ),
            (
                format!("deploy --password \\\n  {m} --env prod"),
                "deploy --password \\\n  [REDACTED] --env prod".to_string(),
            ),
            (
                format!("curl --user \"alice:{m}\" u"),
                "curl --user \"alice:[REDACTED]\" u".to_string(),
            ),
            (
                format!("echo \"password = {m}\" >> app.ini"),
                "echo \"password = [REDACTED]\" >> app.ini".to_string(),
            ),
            (
                format!("make PASSWORD:={m} deploy"),
                "make PASSWORD:=[REDACTED] deploy".to_string(),
            ),
            (
                format!("make TOKEN ::= {m} deploy"),
                "make TOKEN ::= [REDACTED] deploy".to_string(),
            ),
            (
                format!("API_KEY += {m}"),
                "API_KEY += [REDACTED]".to_string(),
            ),
        ] {
            assert_eq!(red(&script), want, "{script:?}");
            let v = argv(&["sh", "-c", &script]);
            assert_eq!(v[2], want, "{script:?}");
            assert!(
                !strs(&execve_argv(&["bash", "-c", &script]))
                    .concat()
                    .contains(m)
            );
            // Idempotent.
            assert_eq!(
                Redactor::new(RedactionPolicy::default()).redact_text(&want),
                None,
                "{want:?}"
            );
        }
        // A new command resets the program and a pending option.
        assert_eq!(
            red("mysql db; cp -pr a b | ssh -p 22 h && mkdir -p x"),
            "mysql db; cp -pr a b | ssh -p 22 h && mkdir -p x"
        );
        assert_eq!(red("app --password; next"), "app --password; next");
        // Ordinary command strings are untouched.
        for kept in [
            "mkdir -p /tmp/a && ssh -p 22 host",
            "docker run --user 1000:1000 img",
            "curl -H 'Accept: a' https://h.invalid/?a=1&b=2",
            "it's a --name value, isn't it",
            "if [ \"$x\" == \"y\" ]; then echo a = b; fi",
            "x == token",
        ] {
            assert_eq!(red(kept), kept);
        }
        // Pretty-printed JSON with a line break after the colon.
        assert_eq!(
            red(&format!(
                "{{\"client_secret\":\n    \"{m}\",\n  \"id\": 1}}"
            )),
            "{\"client_secret\":\n    \"[REDACTED]\",\n  \"id\": 1}"
        );
        assert_eq!(
            red("{\"session\":\n  {\"id\": 1}}"),
            "{\"session\":\n  {\"id\": 1}}"
        );
    }

    /// hunt-privacy 3: a `;` directly before `KEY=` is a shell separator, not a query
    /// parameter separator, unless it follows a `?` in the same word.
    #[test]
    fn semicolon_before_key_is_not_a_query() {
        let m = M;
        for (text, want) in [
            (
                format!("cd /srv;PGPASSWORD=ab#{m} psql -h db"),
                "cd /srv;PGPASSWORD=[REDACTED] psql -h db",
            ),
            (
                format!("cd /srv;PGPASSWORD=ab&{m} psql"),
                "cd /srv;PGPASSWORD=[REDACTED] psql",
            ),
            (format!("true;API_TOKEN=x#{m}"), "true;API_TOKEN=[REDACTED]"),
            (
                format!("https://h/p?a=1;token={m}#frag"),
                "https://h/p?a=1;token=[REDACTED]#frag",
            ),
            (format!("x?a=1 b;token=c#{m}"), "x?a=1 b;token=[REDACTED]"),
        ] {
            assert_eq!(red(&text), want, "{text:?}");
        }
    }

    /// privacy-a 1: the value of a free-text pair is the whole shell word: escaped spaces
    /// and delimiters, `$'…'` and quoted parts belong to it; a nested `KEY=VALUE` inside an
    /// argv element runs to the end of the element.
    #[test]
    fn free_text_values_follow_shell_quoting() {
        let m = M;
        for (text, want) in [
            (
                format!("echo start; PGPASSWORD=pa\\ ss\\#{m} psql"),
                "echo start; PGPASSWORD=[REDACTED] psql",
            ),
            (
                format!("mysql --password=a\\ {m} -h db"),
                "mysql --password=[REDACTED] -h db",
            ),
            (
                format!("app --secret=$'a b {m}' --x"),
                "app --secret=[REDACTED] --x",
            ),
            (
                format!("app --token='ab cd'\"e f {m}\" --x"),
                "app --token=[REDACTED] --x",
            ),
            (
                format!("app --token=ab'c d {m}' --x"),
                "app --token=[REDACTED] --x",
            ),
            (
                format!("export PASSWORD='it'\"'\"'s {m}' x"),
                "export PASSWORD=[REDACTED] x",
            ),
            (
                format!("PGPASSWORD=a'b c'\"d {m}\"'e' psql"),
                "PGPASSWORD=[REDACTED] psql",
            ),
            (
                format!("helm --set password=a\\,{m},user=x y"),
                "helm --set password=[REDACTED] y",
            ),
            // A backslash-escaped quote is text: it does not open a quoted part.
            (
                format!("curl -d token=\\\"{m}\\\",\\\"n\\\":1"),
                "curl -d token=[REDACTED]\",\\\"n\\\":1",
            ),
        ] {
            assert_eq!(red(&text), want, "{text:?}");
        }
        for (el, want) in [
            (
                format!("--set=password=a b#{m}"),
                "--set=password=[REDACTED]",
            ),
            (
                format!("--set=user=bob,password=a b {m}"),
                "--set=user=bob,password=[REDACTED]",
            ),
            (
                format!("-Dx=db.password=a b {m}"),
                "-Dx=db.password=[REDACTED]",
            ),
        ] {
            assert_eq!(argv(&["app", &el])[1], want, "{el:?}");
            assert_eq!(strs(&execve_argv(&["app", &el]))[1], want, "{el:?}");
        }
        // Not nested pairs: query parameters, plain lists.
        for kept in [
            "--url=https://h/?a=1&token=",
            "--opts=a,token",
            "--set=a.b=c",
        ] {
            assert_eq!(argv(&["app", kept])[1], kept);
        }
        assert_eq!(
            argv(&["app", &format!("--url=https://h/?a=1&token={m}&b=2")])[1],
            "--url=https://h/?a=1&token=[REDACTED]&b=2"
        );
    }

    /// privacy-a 2: a header value that continues on the next line (shell
    /// backslash-newline inside a quoted argument, HTTP folding) is redacted there too.
    #[test]
    fn header_value_continuation_lines() {
        let m = M;
        for (text, want) in [
            (
                format!(
                    "curl -sS \\\n  -H \"Authorization: Bearer \\\n{m}\" \\\n  https://a.invalid/x"
                ),
                "curl -sS \\\n  -H \"Authorization: [REDACTED]\n[REDACTED]\" \\\n  https://a.invalid/x",
            ),
            (
                format!("curl -H 'Authorization: \\\nBearer {m}' u"),
                "curl -H 'Authorization: [REDACTED]\n[REDACTED]' u",
            ),
            (
                format!("curl -H \"X-Api-Key: \\\n{m}\" -H \"Cookie: a=1\" u"),
                "curl -H \"X-Api-Key: [REDACTED]\n[REDACTED]\" -H \"Cookie: [REDACTED]\" u",
            ),
            // A quoted header ends at its closing quote; later headers are still found.
            (
                format!("curl -H 'Authorization: Bearer A' -H 'Cookie: {m}' u"),
                "curl -H 'Authorization: [REDACTED]' -H 'Cookie: [REDACTED]' u",
            ),
            (
                format!("Authorization: Bearer\n {m}\nHost: h"),
                "Authorization: [REDACTED]\n[REDACTED]\nHost: h",
            ),
            (
                format!("Authorization: Bearer\r\n\t{m}\r\nHost: h"),
                "Authorization: [REDACTED]\r\n[REDACTED]\r\nHost: h",
            ),
            (
                format!("X-Auth-Token: \\\n{m}\nnext"),
                "X-Auth-Token: [REDACTED]\n[REDACTED]\nnext",
            ),
        ] {
            assert_eq!(red(&text), want, "{text:?}");
            assert_eq!(
                Redactor::new(RedactionPolicy::default()).redact_text(want),
                None,
                "idempotent {want:?}"
            );
        }
        // A quoted header closed on its line ends there; the next lines are kept.
        for kept_tail in [
            "curl -H \"Authorization: Bearer x\" \\\n  https://a.invalid/x",
            "curl -H 'Cookie: a=1' \\\n  -d x \\\n  https://a.invalid/y",
        ] {
            let out = red(kept_tail);
            assert!(out.contains("\n  https://a.invalid/"), "{out:?}");
        }
    }

    /// privacy-b 2: a truncated URL whose password holds a raw `@` keeps no part of it.
    #[test]
    fn truncated_url_password_with_at() {
        let m = M;
        assert_eq!(
            red_cut(&format!("https://alice:pa@{m}PART")),
            "https://alice:[REDACTED]"
        );
        assert_eq!(
            red_cut(&format!("x postgres://app:a@b@{m}")),
            "x postgres://app:[REDACTED]"
        );
        // The host part reached a `/`: the URL ended before the cut.
        assert_eq!(
            red_cut(&format!("https://alice:{m}@host.invalid/pa")),
            "https://alice:[REDACTED]@host.invalid/pa"
        );
        // No password: a lone token or a host port.
        assert_eq!(red_cut("https://tok@host:44"), "https://[REDACTED]@host:44");
        assert_eq!(
            red_cut("see https://host.invalid/a@b"),
            "see https://host.invalid/a@b"
        );
    }

    /// privacy-b 3: URL passwords holding a quote, starting with digits (outside web
    /// schemes), or holding an `@` followed by `/`.
    #[test]
    fn url_passwords_with_quotes_digits_and_at() {
        let m = M;
        for (text, want) in [
            (format!("https://u:pa'{m}@h/"), "https://u:[REDACTED]@h/"),
            (format!("https://u:p\"{m}@h/"), "https://u:[REDACTED]@h/"),
            (
                format!("postgres://app:1234/{m}@db.invalid/x"),
                "postgres://app:[REDACTED]@db.invalid/x",
            ),
            (
                format!("mysql://root:123?{m}@db/y"),
                "mysql://root:[REDACTED]@db/y",
            ),
            (format!("https://u:pa@ss/{m}@h/"), "https://u:[REDACTED]@h/"),
            (
                format!("redis://:1#{m}@cache:6379/0"),
                "redis://:[REDACTED]@cache:6379/0",
            ),
        ] {
            assert_eq!(red(&text), want, "{text:?}");
        }
        for kept in [
            "https://host:8080/path?email=a@b.invalid",
            "https://registry.invalid:443/@types/node",
            "redis://cache:6379/0",
            "postgres://db:5432/app",
            "{\"u\":\"https://h:x\",\"e\":\"a@b\"}",
            "'https://h:8080'@x",
            "git clone 'https://h:x' && echo a@b",
        ] {
            assert_eq!(red(kept), kept, "{kept:?}");
        }
        // A real host after the first `@`: a later `@` is part of the path.
        assert_eq!(
            red(&format!("https://u:{m}@social.invalid/@alice")),
            "https://u:[REDACTED]@social.invalid/@alice"
        );
    }

    /// hunt-privacy 5: `keytool`/`jarsigner` store and key passwords, and OpenSSL
    /// `pass:` arguments and `-k`/`-K`.
    #[test]
    fn keytool_and_openssl_credentials() {
        let m = M;
        assert_eq!(
            argv(&["keytool", "-list", "-storepass", m, "-keypass", m]),
            vec!["keytool", "-list", "-storepass", MARK, "-keypass", MARK]
        );
        assert_eq!(
            argv(&["jarsigner", "-storepass", m, "a.jar", "alias"]),
            vec!["jarsigner", "-storepass", MARK, "a.jar", "alias"]
        );
        assert_eq!(
            argv(&["keytool", &format!("-storepass={m}")])[1],
            "-storepass=[REDACTED]"
        );
        assert_eq!(
            argv(&[
                "openssl",
                "rsa",
                "-passin",
                &format!("pass:{m}"),
                "-in",
                "k.pem"
            ]),
            vec![
                "openssl",
                "rsa",
                "-passin",
                "pass:[REDACTED]",
                "-in",
                "k.pem"
            ]
        );
        assert_eq!(
            argv(&["openssl", "pkcs12", "-passout", &format!("pass:{m}")])[3],
            "pass:[REDACTED]"
        );
        assert_eq!(
            argv(&["openssl", "enc", "-k", m, "-K", m]),
            vec!["openssl", "enc", "-k", MARK, "-K", MARK]
        );
        // Not secrets: other pass phrase sources and other programs' options.
        for kept in [
            vec![
                "openssl",
                "rsa",
                "-passin",
                "env:PW",
                "-passout",
                "file:/run/pw",
            ],
            vec!["openssl", "rsa", "-passin", "stdin"],
            vec!["ls", "-storepass", "x"],
            vec!["app", "-k", "x"],
        ] {
            assert_eq!(argv(&kept), kept);
        }
        // Inside a command string too.
        assert_eq!(
            red(&format!(
                "keytool -importkeystore -srcstorepass {m} -deststorepass {m}"
            )),
            "keytool -importkeystore -srcstorepass [REDACTED] -deststorepass [REDACTED]"
        );
        assert_eq!(
            red(&format!("openssl rsa -in k.pem -passin pass:{m} -out x")),
            "openssl rsa -in k.pem -passin pass:[REDACTED] -out x"
        );
    }

    /// RP-4: `--redact-home` also applies to non-UTF-8 paths (`Bytes` arguments).
    #[test]
    fn home_paths_in_byte_strings() {
        let user_hex = crate::digest::hex(b"someone");
        let policy = RedactionPolicy {
            home_paths: true,
            ..Default::default()
        };
        let mut e = ev(
            "openat",
            vec![
                Arg::Sym {
                    v: "AT_FDCWD".into(),
                },
                Arg::Bytes {
                    hex: crate::digest::hex(b"/home/someone/notes\xff.txt"),
                    truncated: false,
                },
                Arg::Bytes {
                    hex: crate::digest::hex(b"/Users/alice\xfeu/x"),
                    truncated: false,
                },
                Arg::Bytes {
                    hex: crate::digest::hex(b"/home/alice\xffu"),
                    truncated: true,
                },
            ],
        );
        let mut r = Redactor::new(policy);
        r.redact_event(&mut e);
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains(&user_hex), "{json}");
        assert!(!json.contains("someone"), "{json}");
        assert!(!json.contains(&crate::digest::hex(b"alice\xfeu")), "{json}");
        assert!(!json.contains(&crate::digest::hex(b"alice\xffu")), "{json}");
        assert_eq!(
            e.args[1],
            Arg::Bytes {
                hex: crate::digest::hex(b"/home/[USER]/notes\xff.txt"),
                truncated: false
            }
        );
        // Valid UTF-8 after the user name is gone: stored as a string.
        assert_eq!(
            e.args[2],
            Arg::Str {
                v: "/Users/[USER]/x".into(),
                truncated: false
            }
        );
        assert_eq!(
            e.args[3],
            Arg::Str {
                v: "/home/[USER]".into(),
                truncated: true
            }
        );
        assert_eq!(r.count(), 3);
        assert!(e.redacted);
        // Idempotent, and off by default.
        let again = e.clone();
        r.redact_event(&mut e);
        assert_eq!(e, again);
        let mut e = ev(
            "openat",
            vec![Arg::Bytes {
                hex: crate::digest::hex(b"/home/someone/notes\xff.txt"),
                truncated: false,
            }],
        );
        let orig = e.clone();
        Redactor::new(RedactionPolicy::default()).redact_event(&mut e);
        assert_eq!(e, orig);
    }

    #[test]
    fn non_ascii_text_does_not_panic_and_tokens_still_redact() {
        let tok = "ghp_0123456789abcdefghijklmnop";
        for text in [
            "/tmp/café/x".to_string(),
            format!("é{tok}"),
            format!("caf\u{e9} {tok} ünïcödé"),
            format!("日本語 token={SECRET} {tok}"),
            "\u{1F600}eyJ\u{e9}".to_string(),
            format!("ü password=\"é {SECRET}\" ü"),
            format!("https://ü:é{SECRET}/x@h"),
        ] {
            let mut r = Redactor::new(RedactionPolicy::default());
            let out = r.redact_text(&text).unwrap_or_else(|| text.clone());
            assert!(!out.contains(SECRET), "{out}");
            if text.contains(&format!(" {tok}")) {
                assert!(!out.contains(tok), "{out}");
            }
            let _ = r.redact_truncated_text(&text);
        }
    }

    proptest::proptest! {
        #[test]
        fn redact_text_never_panics(s in "\\PC{0,200}") {
            let mut r = Redactor::new(RedactionPolicy { home_paths: true, ..Default::default() });
            let _ = r.redact_text(&s);
            let _ = r.redact_truncated_text(&s);
            let mut argv = vec![s.clone(), "--password".into(), s.clone(), "-u".into(), s];
            r.redact_argv(&mut argv);
        }

        /// Redacting already-redacted text changes nothing (and counts nothing), for text
        /// built from the pieces the rules look for.
        #[test]
        fn redaction_is_idempotent(
            parts in proptest::collection::vec(proptest::sample::select(vec![
                "password", "token", "Authorization", "api_key", "user", "=", ": ", ":", "\"",
                "'", " ", "\n", "\r", "#", "&", "?", ";", ",", "}", "]", "[", "{", "/", "@",
                "://", "https", "Bearer", "ghp_0123456789abcdefghijklmn", "AKIA", ".", "x",
                "8080", "[REDACTED]", "/home/", "é", "-p", "--password", "mysql", "curl",
                "-u", "a:b", "eyJ", "sk-", "\\",
                "$'", "\\ ", ":=", " = ", "..", "./", "//", "/Users/", "home/", "keytool",
                "-storepass", "openssl", "-passin", "pass:", "Cookie: ", "\\\n", "&&", "|",
                "sh", "-c", "PGPASSWORD", "--set=", "postgres", "1234", "\t", "X-Api-Key:",
            ]), 0..24),
            truncated in proptest::bool::ANY,
        ) {
            let text: String = parts.concat();
            let policy = RedactionPolicy { home_paths: true, ..Default::default() };
            let mut r = Redactor::new(policy);
            let once = if truncated {
                r.redact_truncated_text(&text)
            } else {
                r.redact_text(&text)
            }
            .unwrap_or_else(|| text.clone());
            let mut r2 = Redactor::new(policy);
            let twice = if truncated {
                r2.redact_truncated_text(&once)
            } else {
                r2.redact_text(&once)
            };
            proptest::prop_assert_eq!(twice, None, "text {:?} once {:?}", text, once);
            proptest::prop_assert_eq!(r2.count(), 0);

            let mut argv1: Vec<String> = parts.iter().map(|p| p.to_string()).collect();
            r.redact_argv(&mut argv1);
            let mut argv2 = argv1.clone();
            proptest::prop_assert!(!r2.redact_argv(&mut argv2), "{:?}", argv1);
            proptest::prop_assert_eq!(argv1, argv2);
        }
    }

    #[test]
    fn idempotent() {
        let once = red(&format!("--password={SECRET} https://u:{SECRET}@h/"));
        let mut r = Redactor::new(RedactionPolicy::default());
        assert_eq!(r.redact_text(&once), None);
        let once = red("password=[abc] x");
        assert_eq!(r.redact_text(&once), None);
    }

    #[test]
    fn secret_key_names() {
        for k in [
            "password",
            "--api-key",
            "DB_PASSWORD",
            "x-auth",
            "oauth2-bearer",
            "pass",
            "--pass",
            "db_pass",
            "proxy-pass",
            "smtp.pass",
            "session_id",
        ] {
            assert!(is_secret_key(k), "{k}");
        }
        for k in [
            "keyboard", "signal", "bypass", "compass", "askpass", "author", "user", "", "--",
            "passage",
        ] {
            assert!(!is_secret_key(k), "{k}");
        }
    }
}
