# Privacy and redaction

A system call trace is a detailed record of what a program did: the files it opened, the
programs it ran, the addresses it connected to, and often fragments of the data it read and
wrote. This page describes what Runfoil captures, what it removes before anything is written,
where exactly that happens relative to the integrity manifest, who owns the raw input, and
what risk remains. The redaction code is `crates/runfoil-core/src/redact.rs` (profile
`runfoil-redact/1`).

Runfoil sends nothing anywhere. It has no network code, no telemetry and no update check. All
data stays in the files you name.

## 1. What is captured

**Imported traces** (`runfoil import strace FILE`) contain whatever the tracer printed. With
the recommended `strace -f -ttt -T -y`, that is, per system call: the process and task ID, an
epoch timestamp, the call name, its arguments (paths, flags, numbers, strings up to the
tracer's string limit, structures), the return value, the errno and its description, the
duration, and the path or socket behind each descriptor (`-y`). Signals and process exits
are recorded too. Without `strace -v`, environment arrays are abbreviated by the tracer to
`/* N vars */`; with `-v` they include names and values.

**Live captures** (`runfoil capture`, supported only on Linux; tested with strace 6.8 on
GitHub-hosted Ubuntu 24.04 runners) run `strace -f -ttt -T -y -s 256`: the same
information, with string arguments cut by the tracer after 256 bytes. Runfoil also records,
in `capture.live`: the program and its arguments (after redaction), the completion reason,
the traced program's exit status, the wall time, the limits, the tracer version and options
(the spool path is recorded as the literal `<spool>`), and the platform as operating system
and architecture only ([CAPTURE.md](CAPTURE.md)).

Runfoil's own metadata never includes host names, user names, environment values of its own
process, or the working directory. It reads three environment variables: `PATH` (to find
`strace`), `TMPDIR` (for the capture spool) and `SOURCE_DATE_EPOCH` (the recorded creation
time). The traced program and the tracer inherit Runfoil's environment unchanged, because
the program needs it. The trace content is a different matter: whatever the traced program
passed to the kernel is recorded, including host names and other identifiers (section 6).

## 2. What is redacted before persistence

Every event is redacted as it leaves the parser, before it is added to the evidence
document. The same redactor processes the imported file name and the live-capture argument
vector. Defaults (always on in the CLI):

| What | Treatment | Example in the evidence |
| --- | --- | --- |
| I/O payload buffers: the buffer argument of `read`, `write`, `pread64`, `pwrite64`, `pread`, `pwrite`, `send`, `sendto`, `recv`, `recvfrom`, `msgsnd`, `msgrcv`, `mq_timedsend`, `mq_timedreceive`, `getrandom`, the payload arguments of `add_key`, `keyctl` and `request_key`, and the value argument of `setxattr`, `lsetxattr`, `fsetxattr`, `getxattr`, `lgetxattr` and `fgetxattr` | Replaced by its length | `[REDACTED:payload len=58]` |
| Payload fields inside structures: `iov_base` and `msg_control` fields (any syscall listed here), the `value` field of `setxattrat`/`getxattrat`, and, for `readv`, `writev`, `preadv`, `pwritev`, `preadv2`, `pwritev2`, `sendmsg`, `recvmsg`, `sendmmsg`, `recvmmsg`, `vmsplice`, `process_vm_readv` and `process_vm_writev`, the first string (or `"in" => "out"` pair) of every structure printed without field names inside an array, at any depth: an iovec element in older strace output (`[{"data", 4}]`), also inside a `msghdr` or an unnamed `mmsghdr` | Replaced by its length | `[REDACTED:payload len=4]` |
| An imported `<... NAME resumed>` line of one of the syscalls in the two rows above (the extended-attribute calls included), whose start line is missing or belongs to a different call, so the argument positions are unknown | Every string value of the record replaced by its length | `[REDACTED:payload len=12]` |
| Text the traced program wrote into the trace stream inside a record of a syscall from the first two rows (strace and the program sharing one stream, `write(2, "x", 1x) = 1`): an unmodeled expression argument, and every argument past the call's argument count | Replaced by a payload marker | `[REDACTED:payload]` |
| An imported `<... execve resumed>`/`<... execveat resumed>` line without its start line (or after a different call) | The argument-vector rules and the environment rule apply to every array of the record | `--token` followed by `[REDACTED]`, `MYVAR=[REDACTED]` |
| The option value (argument 4) of `setsockopt` and `getsockopt` when printed as text, also inside a structure | Every string value replaced by its length | `[REDACTED:payload len=16]` |
| Environment values in `execve`/`execveat` environment arrays | Value dropped, name kept | `API_TOKEN=[REDACTED]` |
| A whole argument `--NAME=VALUE`, `-NAME=VALUE` or `NAME=VALUE` whose name (letters, digits, `_`, `-` and `.`) designates a secret, also when such a pair is nested in the value of another one (`--set=password=VALUE`, `--set=user=bob,password=VALUE`) | Everything after that `=` (when not empty) replaced, whatever it contains (spaces, `#`, `&`, `;`, `,`, quotes) or starts with | `--password=[REDACTED]`, `PGPASSWORD=[REDACTED]` |
| The argument after an option `--NAME` whose name designates a secret | Whole argument replaced | `--token` followed by `[REDACTED]` |
| Program-specific credential options, after an argument (not starting with `-`) whose base name is one of the programs listed below, so `sudo mysql …` counts. The split `--NAME VALUE` rule and these options also apply between the shell words of any string, such as the script of `sh -c` (quotes, `$'…'` and backslash escapes are honored; `;`, `\|`, `&`, `(`, `)`, backticks and line breaks start a new command; a quote without its closing quote runs to the end of the line) | See the list below | `-p[REDACTED]`, `alice:[REDACTED]` |
| User information in URLs | Password (or a lone token) replaced | `https://alice:[REDACTED]@host/` |
| `key=value`, `key: value`, `key:"value"`, quoted values and JSON/YAML `"key": "value"` pairs whose key designates a secret, and query parameters | Value replaced (exact value rules below) | `token=[REDACTED]`, `"password":"[REDACTED]"`, `?access_token=[REDACTED]&…` |
| Header-style values: `Authorization:`, `Proxy-Authorization:`, `Cookie:`, `Set-Cookie:`, `X-Api-Key:`, `X-Auth-Token:`, `X-Amz-Security-Token:`, `Private-Token:`, on every line of a multi-line string | Value replaced up to the end of that line, or, for a header inside a quoted string, up to the closing quote (later headers on the line are checked too). A value that continues is replaced on the following lines too: inside a quoted string its line does not close, up to the closing quote; otherwise while the line ends with a backslash (shell line continuation) or the next line starts with a space or tab (HTTP folding) | `Authorization: [REDACTED]` |
| Known token shapes: GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), GitLab (`glpat-`), Slack (`xoxb-`, `xoxp-`, `xoxa-`, `xoxs-`), `sk-` style API keys, AWS access key IDs (`AKIA`, `ASIA`), JWTs (`eyJ…` with two dots), each above a minimum length | Token replaced | `[REDACTED]` |
| Strings cut short (marked `truncated`), see below | Partial URL password or partial token replaced | `https://alice:[REDACTED]` |
| A string containing a PEM private key header (`-----BEGIN … PRIVATE KEY`) | Whole string replaced | `[REDACTED]` |
| Structure fields whose name designates a secret | Field value replaced | `[REDACTED:secret_field]` |
| Non-UTF-8 byte strings that match any pattern above when decoded | Whole value replaced | `[REDACTED:secret_pattern len=N]` |
| A non-UTF-8 argument holding a command-line secret | Readable option prefix kept, value replaced; without a readable prefix the whole argument | `--token=[REDACTED]`, `[REDACTED:argv_secret]` |

**Secret names.** Key and option names are matched case-insensitively after removing leading
dashes and every `-`, `_` and `.`: names containing `password`, `passwd`, `passphrase`,
`secret`, `token`, `apikey`, `accesskey`, `privatekey`, `credential`, `authorization`,
`bearer`, `cookie`, `session`, `sessionid` or `signature`; names that are or end with `key`,
`sig`, `auth` or `pwd`; and `pass` as the whole name or after a `-`, `_` or `.` (`--pass`,
`db_pass`, `proxy-pass`; not `bypass` or `compass`). A short list of known non-secret names
(`keyboard`, `keymap`, `keys`, `signal`, `sigaction`, `author`, `authority`, `keepalive`, …)
is excluded.

**Program-specific credential options.** Ordinary short options of other programs stay
untouched (`mkdir -p dir`, `ssh -p 22 host`, `cp -pr`).

* `mysql`, `mysqldump`, `mysqladmin`, `mysqlimport`, `mysqlshow`, `mysqlcheck`, `mysqlpump`,
  `mysqlslap`, `mysqlbinlog` and the `mariadb` equivalents: `-pVALUE` becomes `-p[REDACTED]`.
  A bare `-p` makes the client prompt, so the next argument (a database name) is kept.
* `sshpass`: `-p VALUE` and `-pVALUE`. Its options end at the command it runs, so in
  `sshpass -p X ssh -p 22 host` only `X` is replaced.
* `redis-cli`, `valkey-cli`: `-a VALUE` (and `--pass VALUE` through the secret-name rule).
* `curl`: `-u`, `-U`, `-E`, `--user`, `--proxy-user`, `--cert`, `--proxy-cert` followed by
  `user:VALUE` (split, attached as `-uuser:VALUE`, or `--user=user:VALUE`): everything after
  the first `:` is replaced (`alice:[REDACTED]`). A value without `:` is kept.
  `--oauth2-bearer VALUE` is covered by the secret-name rule.
* `wget`: `--user`, `--proxy-user`, `--http-user`, `--ftp-user` with `user:VALUE` (split or
  `=`), as for curl. `--password`, `--http-password`, `--ftp-password` and
  `--proxy-password` are covered by the secret-name rule.
* `keytool`, `jarsigner`: `-storepass`, `-keypass`, `-srcstorepass`, `-deststorepass`,
  `-srckeypass`, `-destkeypass` and `-new` followed by `VALUE` (or attached as
  `-storepass=VALUE`).
* `openssl`: `-passin`, `-passout`, `-pass` and `-password` followed by `pass:VALUE` become
  `pass:[REDACTED]` (the `env:`, `file:`, `fd:` and `stdin` sources are kept); `-k VALUE` and
  `-K VALUE`.

**Value rules for `key=value` text.** The value is the shell word that starts after the
separator. A quoted value (`"…"` or `'…'`, a backslash escapes the next character inside
`"…"`) is the text between the quotes, or up to the end of the line when the quote is not
closed; when more of the same word follows the closing quote (`'a b'"c d"e`, `'it'"'"'s'`),
the whole word is replaced. An unquoted value runs to the next whitespace; a backslash-escaped
space or delimiter (`pa\ ss\#x`), a quoted part (`ab'c d'`) and an ANSI-C part (`$'a b'`)
belong to it, and a quote preceded by a backslash is text. A `,`, `;`, `)`, `]`, `}` or quote
ends it earlier only when followed by whitespace, the end of the text or another of these
characters, so `--token=a#b,c` inside a shell script is replaced as a whole. After `?` or
`&`, or after `;` inside a URL query (a `?` earlier in the same word), `&` and `#` also end
the value; after any other `;` (`cd /srv;PGPASSWORD=…`) they do not. When the value is an
authentication scheme (`Bearer`, `Basic`, `Digest`, `Token`, `Negotiate`, `NTLM`), the
following word is part of it. `key: value` needs a space or tab after the colon unless the
value is quoted (`key:"value"`), so `12:30` or `host:port` are not pairs; after a quoted
JSON key the value may start on the next line. `key = value` (spaces on both sides) and
`make` assignments (`KEY:=value`, `KEY::=value`, `KEY+=value`, `KEY?=value`) are pairs too.
Under a JSON key, an object or array value is not replaced (its own keys are checked).

**URL user information.** In `scheme://user:password@host` the authority ends at `/`, `?`,
`#`, whitespace or a quote, and everything before its last `@` is user information: the part
after the first `:` (or a lone token) is replaced. The password may contain those delimiters
unencoded. When the authority holds `user:` but no `@` and ends at `/`, `?` or `#`
(`postgres://app:pa/ss@db/x`), everything from that `:` to the last `@` before the next
whitespace or quote is replaced, unless the authority is a bracketed IPv6 literal or the text
after `:` is a port (digits only); digits count as a port only in `http`, `https`, `ws`,
`wss`, `ftp` and `ftps` URLs, and in other schemes (`postgres://app:1234/x@db/y`) they are
replaced when a host name follows that `@`. When the authority ends at a quote
(`https://u:pa'ss@host/`), the text up to the last `@` before the next whitespace or quote is
replaced when a host name follows it. When the text after the authority's `@` is not a host
name (no `.`) and a later `@` in the same token is followed by one (`https://u:pa@ss/x@host/`),
everything up to that later `@` is replaced.

**Strings cut short.** The tracer cuts long strings (`-s`, 256 bytes under
`runfoil capture`) and the parser cuts any string at `max_string_bytes` (default 4096); both
mark the argument `truncated`. In a truncated string, two extra rules apply to its end: a
URL that runs into the cut with `user:` in its authority and either no `@` after it or no
`/`, `?` or `#` after its last `@` (the cut may have hit a password holding an unencoded
`@`) loses everything after that `:` (unless a port followed by `/`, `?` or `#` comes
first), and a known token prefix whose characters run into the cut is replaced whatever its
remaining length (a cut JWT needs no dots). Live-capture argument elements longer than 4096
bytes are cut by Runfoil before redaction. The evidence does not mark the cut, but the
importer applies the same two tail rules to the cut end.

All text rules are repeated until they change nothing, so redaction is idempotent: redacting
redacted text finds nothing new. Every rule is linear in the length of the text.

Optional: `--redact-home` (on `import strace` and `capture`) also replaces the user name in
`/home/<user>/…` and `/Users/<user>/…` paths with `[USER]`. The path after the prefix is
read component by component the way lexical normalization reads it (a component ends at `/`,
`"`, whitespace or the end of the text): empty and `.` components are skipped, every
ordinary component that names an entry directly under `/home` or `/Users` becomes `[USER]`
(`/home/./alice/x` → `/home/./[USER]/x`, `/home//alice` → `/home//[USER]`,
`/home/alice/../bob` → `/home/[USER]/../[USER]`), a `..` at the `/home` level leaves it
(`/home/../etc/shadow` is kept as recorded), and a `home/` or `Users/` component inside the
path starts again. Only ordinary components are replaced, so a path keeps its meaning. It
applies inside non-UTF-8 byte strings too; when the result is valid UTF-8 it is stored as a
string. It is **off by default**, so home-directory user names stay in the evidence and in
every output derived from it. `--redact-home` works on the recorded text. A user name
recorded only as a relative path component stays in the evidence as recorded: after
`chdir("/home")` then `chdir("alice")`, in `openat(AT_FDCWD, "../alice/x", …)` from a
directory under `/home`, or in `openat` on a `/home` descriptor with `alice/x`. The importer
does not guess. The trace does not record the starting working directory, and a `..` taken
after a symbolic link can lead outside `/home`, so treating such a component as a user name
could replace names that are not user names. When the working directory or descriptor path
is known, every path the runtime derives is redacted. Diagnoses, reports, graphs and the
export then show `[USER]`, including the export's event arguments and process executables,
where exactly the components the runtime path shows as `[USER]` are replaced. Only the
evidence file and `runfoil inspect --event` still show the recorded argument (for example
`../alice/x`). When an open's `-y` annotation is known but the working directory is not,
outputs show only the redacted annotation; the relative argument, which can name a user, is
not repeated as a "path argument" note. A relative `AF_UNIX` socket path is a path too: once
the working directory is known it is joined and redacted like any other path. While the
working directory is still unknown, the runtime keeps the path relative (`./../alice/x`),
and diagnoses, reports, graphs and exports show it as recorded (section 6).

What is redacted is recorded in the evidence: `capture.redaction` holds the profile, which of
the three policies applied, and `redacted_values`, the number of values replaced. Each event
that lost a value has `redacted: true`. Reports repeat this under Environment and
Limitations.

The CLI offers no way to turn payload or environment redaction off, and no way to add
patterns. The rules on this page are profile `runfoil-redact/1`; a change to them in a later
release gets a new profile identifier.

## 3. Where redaction sits relative to the manifest

The order of operations for both `import strace` and `capture` is:

1. The importer reads the raw input in chunks and hashes **every consumed raw byte** into
   `capture.source.sha256` (and `capture.source.bytes`). The capture ID is derived from that
   digest together with the parse limits and the redaction policy (profile
   `runfoil-capture-id/1`, `crates/runfoil-core/src/ids.rs`).
2. Each line is parsed into a record, and the record is **redacted before it becomes an
   event of the document** (`crates/runfoil-strace/src/builder.rs`, through
   `crates/runfoil-strace/src/safe_redact.rs`). The imported file name is reduced to its base
   name and redacted (`crates/runfoil-strace/src/lib.rs`). Live-capture argv is redacted the
   same way.
3. The finished, already-redacted document is serialized
   (`crates/runfoil-evidence/src/codec.rs`).
4. The manifest records the SHA-256 and length of exactly those serialized bytes and is
   written last as the commit point (`crates/runfoil-evidence/src/bundle.rs`,
   [INTEGRITY.md](INTEGRITY.md)).

So **the point at which redaction changes the bytes covered by the manifest is step 2**:
redaction happens before persistence, the manifest digest covers already-redacted bytes, and
it never covers an unredacted value, because no unredacted value is ever serialized.
Consequences:

* Changing the redaction policy (for example adding `--redact-home`) changes the evidence
  bytes and therefore the evidence digest, and, because the policy is part of the capture-ID
  derivation, also the capture ID. It does not change `capture.source.sha256`, which
  describes the raw input.
* Redaction cannot be undone. Runfoil keeps no unredacted copy.
* `capture.source.sha256` is a digest of the raw trace. It reveals no content, but someone
  who holds a candidate raw trace can confirm that it is the input.

## 4. Raw input ownership

* **Runfoil never writes the raw strace input.** For `import strace`, the trace file is yours:
  Runfoil reads it and records only its base name (redacted) and its digest. You decide where
  it is kept and who may read it.
* **Live capture spool.** During `runfoil capture`, the tracer writes to a private spool
  directory (mode `0700`, file mode `0600`) in `$TMPDIR` or `/tmp`. Runfoil deletes it after
  the import and on every error path; if deletion fails, it reports the path so you can
  remove it ([CAPTURE.md#spool](CAPTURE.md#spool)). The raw trace of a live capture therefore
  exists only while the capture runs, with one exception: if Runfoil is killed with
  `SIGKILL`, it cannot clean up, and the spool directory (mode `0700`, file `0600`) stays
  until the next capture with the same `TMPDIR` removes it as stale
  ([CAPTURE.md#spool](CAPTURE.md#spool)).
* **`runfoil inspect --event ID --source RAW_FILE`** prints the event's raw source lines
  **as recorded, without redaction**, after checking that the file's SHA-256 matches
  `capture.source.sha256`. A warning on standard error says so:
  `runfoil: warning: --source prints raw input lines as recorded; they are not redacted`.
  Do not paste that output where the raw trace itself may not go.
* **The traced program's own output.** Under `runfoil capture`, the program's standard
  output and standard error pass through unchanged (tracer messages are filtered out of
  standard error and kept only in redacted, bounded form for the summary). A tracer message
  that follows a partial line of the traced program (no newline yet) is recognized too and
  is never forwarded unredacted. Runfoil does not redact what the program prints.

## 5. What the outputs contain

Every output is derived from the redacted evidence:

| Output | Contains |
| --- | --- |
| Evidence (`runfoil-evidence/1`) | Redacted events with paths, endpoints, flags, return values, errno, timestamps, durations and payload lengths; processes; accounting |
| Manifest | Digest, length, counts, completeness, producer; no event content |
| Findings and diagnoses | Only paths, endpoints, program names, system call, errno and signal names, process and event IDs, PIDs, exit statuses and byte counts. Argument vectors, environment values and payloads are never rendered in findings, even when present in the evidence. |
| Reports (text, Markdown, HTML, JSON) | The findings, plus capture metadata (digests, source file base name, counts, redaction summary), process tables (executables, not arguments), and, where present, the redacted traced command of a live capture and the redacted, bounded exec arguments in diff and baseline sections |
| `inspect --event` | The event's redacted arguments (bounded summary) |
| JSONL export (`runfoil-export/1`) | Redacted arguments of every event, and everything above |
| Graph, diff, fingerprint, baseline | Paths, endpoints, program names and roles from the redacted evidence; no additional redaction |

Every file Runfoil writes has mode `0600`, whatever your umask (Runfoil sets the mode again
when the umask removed bits). On a file system that does not store Unix permissions
(exFAT, FAT, some network shares) the mode comes from the mount options. Output that you
redirect yourself (`runfoil diagnose e.json --format json > diagnosis.json`) is created by
your shell with your umask's permissions instead; use `-o FILE` where a command offers it.
What happens to a file after that (copying, attaching to a ticket, ingesting into a log
platform) is up to you.

The tests plant a dummy credential marker (recorded in `fixtures/acceptance/labels.json`) in
an argument, a configuration file read and an HTTP header, and check that no persisted or
rendered output contains it (`crates/runfoil-analysis/tests/limits_privacy.rs` and the
acceptance tests). Step 10 of the [README quickstart](../README.md#five-minute-offline-investigation)
shows the same check.

## 6. Residual risk

Redaction is pattern-based. It reduces exposure; it does not guarantee that an output is free
of secrets or personal data.

* **Unrecognized shapes and positions.** A secret passed as a positional argument
  (`app hunter2`), embedded in a path (`/srv/backup-<token>/`), under an option or key name
  that does not designate a secret, in a custom header, as a short option or a
  `--user user:password` value of a program not listed in section 2 (`app -p X`,
  `app -pX`, `app --user alice:X`; or combined with other flags, as in `mysql -vpX`), as a
  JSON number or nested value, as a payload buffer at an argument position other than the
  documented one (a hand-edited or malformed line such as `write(1, "a", "b", 1)`), or in
  any other format the patterns do not know stays in the evidence. Write the trace to its own
  file (`strace -o`). When the traced program writes to the same stream as strace, the copy
  of its output is redacted where it lands inside the record of a payload call, and lines of
  its own output are counted as malformed lines and never stored, but a copy parsed as an
  ordinary argument at another position stays.
* **Encoded secrets.** Patterns match the text as recorded. A secret in Base64, hex or
  URL-encoded form (`password%3Dhunter2`) is not decoded and is replaced only when its
  surrounding text matches a rule (for example `Authorization: Basic …` or a `?token=`
  parameter).
* **Secrets split across system calls or arguments.** Each string is redacted on its own.
  A secret assembled from several calls or strings (an option name in one `execve`
  argument list and its value in another, a key spread over several file names, a value
  written in pieces outside the payload calls listed in section 2) is not recognized.
* **Command strings and URL shapes.** Inside strings such as the script of `sh -c`, the
  command-line rules split the text into shell words with a simplified grammar (no variable
  expansion, here-documents or aliases): a secret passed through a variable (`-p"$PW"`
  records `$PW`), combined short options (`curl -su user:X`, `mysql -vpX`) and options of
  programs not listed in section 2 stay as recorded. A URL password that starts with digits
  followed by `/`, `?` or `#` in an `http`, `https`, `ws`, `wss`, `ftp` or `ftps` URL
  (`https://u:1234/x@host/`) cannot be told from a port followed by a path and stays in the
  evidence.
* **Host names and other identifiers in trace content.** Runfoil's own metadata names no
  host (section 1), but the trace records what the program did: `uname` results (the
  `nodename` field), `sethostname`/`setdomainname` arguments, host names in paths and socket
  addresses, machine and boot IDs, user and group IDs, and similar identifiers stay in the
  evidence.
* **Paths and names are personal data.** Paths reveal user names (unless `--redact-home`),
  project, customer and document names. Program names and arguments that are not secrets
  stay visible. `--redact-home` works on the recorded text. A user name recorded only as a
  relative path component stays in the evidence as recorded: after `chdir("/home")` then
  `chdir("alice")`, in `openat(AT_FDCWD, "../alice/x", …)` from a directory under `/home`,
  or in `openat` on a `/home` descriptor with `alice/x`. The importer does not guess,
  because the trace does not record the starting working directory and a `..` taken after
  a symbolic link can lead outside `/home`. When the working directory or descriptor path
  is known, runtime-derived outputs (diagnoses, reports, graphs, and the export's op paths,
  event arguments and process executables) show `[USER]` for such components; only the
  evidence file and the `runfoil inspect --event` argument view still show the recorded
  relative argument. While the working directory is still unknown, the runtime keeps the
  path relative (`./../alice/x`), and every output shows it as recorded.
* **Network endpoints** (IP addresses, ports, Unix socket paths) are kept; they are needed
  for diagnosis.
* **Metadata.** Timestamps, durations, payload lengths and process structure remain and can
  reveal activity patterns or the size of a secret.
* **Truncated strings.** The tail rules of section 2 cover a URL password or a known token
  prefix that runs into the cut. A secret whose key, option name or prefix was cut away, a
  lone token in URL user information cut before its `@` (`https://TOKEN…` cannot be told
  from a host name) can still leave a partial secret. This applies to live-capture
  argument elements cut at 4096 bytes too.
* **Free text from the tracer** (`errno_text`, annotations, tracer diagnostics) is
  redacted with the same patterns only.
* **Raw input files and raw lines.** The raw trace you import, any copy of it, and the raw
  lines printed by `inspect --source` are not redacted; keeping them safe is the operator's
  responsibility (section 4). The traced program's own output during capture is not
  redacted either.
* **Derived files** (baselines, exports, reports) inherit whatever the evidence contains.
  A baseline in particular is meant to be stored for a long time and reviewed by others.

Recommendations:

1. Treat evidence, baselines, exports and reports as sensitive. Share them only with people
   allowed to see the traced activity.
2. Use `--redact-home` when user names matter.
3. Before sharing, search the outputs for values you know must not appear. For exports,
   `python3 -I scripts/check-export.py --forbid VALUE export.jsonl` fails if `VALUE`
   appears in any line or decoded string, without echoing it
   ([INTEGRATIONS.md](INTEGRATIONS.md)). Search in the forms the outputs use: Markdown
   reports backslash-escape ASCII punctuation (`a_b` is written `a\_b`), HTML reports
   escape `&`, `<`, `>` and quotes, and a value inside a non-UTF-8 string is stored as
   lowercase hex in the evidence and export.
4. Keep raw traces under the same or stricter control than the program's data.
5. Use synthetic inputs in bug reports and tests; never attach real host traces
   ([SECURITY.md](../SECURITY.md), [CONTRIBUTING.md](../CONTRIBUTING.md)).

Related: [security/THREAT_MODEL.md](security/THREAT_MODEL.md),
[EVIDENCE_MODEL.md](EVIDENCE_MODEL.md), [OUTPUTS.md#privacy](OUTPUTS.md#privacy),
[LIMITATIONS.md](LIMITATIONS.md).
