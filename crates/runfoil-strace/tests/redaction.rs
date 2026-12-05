//! Redaction of records the core redactor cannot position (orphan and mismatched resumes of
//! payload syscalls), and of record parts outside the arguments (unknown syscall names,
//! return text, source name and live argv).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{check_invariants, event_at_line, import, import_with};
use runfoil_core::digest::hex;
use runfoil_core::limits::ParseLimits;
use runfoil_core::model::{Arg, LiveCaptureInfo, ParseQuality, SourceKind};
use runfoil_core::redact::RedactionPolicy;
use runfoil_strace::{ImportOptions, import_bytes, import_live_reader, import_reader};

const M1: &str = "RUNFOIL_DUMMY_SECRET_FIX_1";
const M2: &str = "RUNFOIL_DUMMY_SECRET_FIX_2";
const M3: &str = "RUNFOIL_DUMMY_SECRET_FIX_3";
const M4: &str = "RUNFOIL_DUMMY_SECRET_FIX_4";
const M5: &str = "RUNFOIL_DUMMY_SECRET_FIX_5";

fn payload(len: usize) -> Arg {
    Arg::Redacted {
        reason: "payload".into(),
        len: Some(len as u64),
    }
}

fn json(doc: &runfoil_core::model::EvidenceDocument) -> String {
    String::from_utf8(runfoil_core::json::to_pretty_bytes(doc).unwrap()).unwrap()
}

#[test]
fn orphan_resume_of_a_read_keeps_no_payload() {
    let text = format!("100 1.0 <... read resumed>\"MARK_{M1}_payload\", 100) = 18\n");
    let doc = import(&text);
    assert!(!json(&doc).contains(M1));
    let e = &doc.events[0];
    assert_eq!(e.name, "read");
    assert!(e.notes.contains(&"orphan_resume".to_string()));
    assert_eq!(e.args[0], payload(format!("MARK_{M1}_payload").len()));
    assert_eq!(e.args[1], Arg::Int { v: 100 });
    assert!(e.redacted);
    assert_eq!(doc.capture.redaction.redacted_values, 1);
}

#[test]
fn orphan_resumes_of_every_payload_family_keep_no_payload() {
    let lines = [
        format!("1 <... recvfrom resumed>\"{M1}\", 4096, 0, NULL, NULL) = 26\n"),
        format!("2 <... recv resumed>\"{M2}\", 64, 0) = 26\n"),
        format!("3 <... pread64 resumed>\"{M3}\", 64, 0) = 26\n"),
        format!("4 <... pread resumed>\"{M3}\", 64, 0) = 26\n"),
        format!("5 <... pwrite resumed>\"{M3}\", 26, 0) = 26\n"),
        format!(
            "6 <... readv resumed>[{{iov_base=\"{M4}\", iov_len=26}}, {{iov_base=\"x\", iov_len=1}}], 2) = 27\n"
        ),
        format!(
            "7 <... recvmsg resumed>{{msg_name=NULL, msg_iov=[{{iov_base=\"{M5}\", iov_len=26}}], msg_iovlen=1, msg_controllen=0, msg_flags=0}}, 0) = 26\n"
        ),
        format!("8 <... write resumed>\"{M1}\\n\", 27) = 27\n"),
        format!("9 <... sendto resumed>\"{M2}\", 26, MSG_NOSIGNAL, NULL, 0) = 26\n"),
        format!("10 <... getrandom resumed>\"\\x{M4}\", 16, 0) = 16\n"),
    ];
    let text: String = lines.concat();
    let doc = import(&text);
    let out = json(&doc);
    for m in [M1, M2, M3, M4, M5] {
        assert!(!out.contains(m), "{m} leaked");
    }
    assert_eq!(doc.events.len(), lines.len());
    for e in &doc.events {
        assert!(e.redacted, "{}", e.name);
        assert_eq!(e.parse, ParseQuality::Partial);
    }
    // Numbers, flags and symbols are kept.
    let readv = event_at_line(&doc, 6);
    assert_eq!(readv.args.last(), Some(&Arg::Int { v: 2 }));
    assert!(doc.capture.redaction.redacted_values >= lines.len() as u64);
}

#[test]
fn mismatched_resume_of_a_payload_syscall_keeps_no_payload() {
    let text = format!(
        "100 read(3,  <unfinished ...>\n100 <... write resumed>\"{M2}\", 26) = 26\n100 <... sendmsg resumed>{{msg_iov=[{{iov_base=\"{M3}\", iov_len=26}}]}}, 0) = 26\n"
    );
    let doc = import(&text);
    let out = json(&doc);
    assert!(!out.contains(M2));
    assert!(!out.contains(M3));
    let read = event_at_line(&doc, 1);
    assert!(read.notes.contains(&"mismatched_resume".to_string()));
    let write = event_at_line(&doc, 2);
    assert_eq!(write.name, "write");
    assert_eq!(write.args[0], payload(M2.len()));
    assert_eq!(doc.capture.redaction.redacted_values, 2);
}

#[test]
fn orphan_resume_after_a_dropped_long_line_keeps_no_payload() {
    // The unfinished half is longer than max_line_bytes and dropped, so only the fragment
    // carrying the buffer is left.
    let text = format!(
        "400 read(3</srv/{}/x.conf>,  <unfinished ...>\n401 getpid() = 401\n400 <... read resumed>\"api_password_is {M1}\\n\", 4096) = 47\n400 +++ exited with 0 +++\n",
        "d".repeat(300)
    );
    let limits = ParseLimits {
        max_line_bytes: 200,
        ..ParseLimits::default()
    };
    let doc = import_with(text.as_bytes(), limits);
    assert_eq!(doc.accounting.lines_dropped, 1);
    assert!(!json(&doc).contains(M1));
    let read = event_at_line(&doc, 3);
    assert!(matches!(&read.args[0], Arg::Redacted { reason, .. } if reason == "payload"));
}

#[test]
fn partial_payload_rule_follows_the_payload_policy() {
    let text = "1 <... read resumed>\"harmless text\", 100) = 13\n";
    let opts = ImportOptions {
        redaction: RedactionPolicy {
            payloads: false,
            ..RedactionPolicy::default()
        },
        ..ImportOptions::default()
    };
    let doc = import_bytes(text.as_bytes(), &opts);
    check_invariants(&doc);
    assert_eq!(
        doc.events[0].args[0],
        Arg::Str {
            v: "harmless text".into(),
            truncated: false
        }
    );
    assert_eq!(doc.capture.redaction.redacted_values, 0);
    // Orphans of other syscalls keep their (non-secret) strings.
    let doc = import("1 <... openat resumed>\"/etc/hostname\", O_RDONLY) = 3\n");
    assert!(matches!(&doc.events[0].args[0], Arg::Str { .. }));
}

#[test]
fn paired_resume_redacts_by_position_as_before() {
    let text = format!("1 read(3,  <unfinished ...>\n1 <... read resumed>\"{M1}\", 64) = 26\n");
    let doc = import(&text);
    assert!(!json(&doc).contains(M1));
    let e = &doc.events[0];
    assert_eq!(e.args[0], Arg::Int { v: 3 });
    assert_eq!(e.args[1], payload(M1.len()));
    assert_eq!(e.parse, ParseQuality::Complete);
    assert_eq!(doc.capture.redaction.redacted_values, 1);
}

#[test]
fn unknown_syscall_names_and_return_text_are_redacted() {
    let doc = import(concat!(
        "1 AKIAABCDEFGHIJKLMNOP(0) = 0\n",
        "1 frob(1) = -1 EPERM (token=RUNFOIL_DUMMY_SECRET_FIX_6)\n",
        "1 getpid() = AKIAQRSTUVWXYZABCDEF\n",
        "1 AKIAABCDEFGHIJKLMNOQ(0 <unfinished ...>\n",
    ));
    let out = json(&doc);
    assert!(!out.contains("AKIAABCD"), "{out}");
    assert!(!out.contains("AKIAQRST"));
    assert!(!out.contains("RUNFOIL_DUMMY_SECRET_FIX_6"));
    for e in &doc.events {
        assert!(e.redacted, "{}", e.id);
    }
    assert!(doc.capture.redaction.redacted_values >= 4);
    // Known syscall names are never rewritten.
    assert_eq!(doc.events[2].name, "getpid");
}

#[test]
fn source_name_and_live_argv_are_redacted_and_counted() {
    let opts = ImportOptions {
        source_name: Some("/tmp/x/token=RUNFOIL_DUMMY_SECRET_FIX_7.strace".into()),
        source_kind: SourceKind::LiveCapture,
        live: Some(LiveCaptureInfo {
            argv: vec![
                "tool".into(),
                "--password".into(),
                "RUNFOIL_DUMMY_SECRET_FIX_8".into(),
            ],
            completion: runfoil_core::model::CompletionReason::ChildExited,
            child_exit: None,
            wall_time_ms: 1,
            timeout_ms: None,
            max_trace_bytes: 1,
            tracer_version: None,
            tracer_options: Vec::new(),
            platform: runfoil_core::model::Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
        }),
        ..ImportOptions::default()
    };
    let doc = import_bytes(b"1 getpid() = 1\n", &opts);
    check_invariants(&doc);
    let out = json(&doc);
    assert!(!out.contains("RUNFOIL_DUMMY_SECRET_FIX_7"));
    assert!(!out.contains("RUNFOIL_DUMMY_SECRET_FIX_8"));
    assert_eq!(doc.capture.redaction.redacted_values, 2);
}

fn live_info(argv: Vec<String>) -> LiveCaptureInfo {
    LiveCaptureInfo {
        argv,
        completion: runfoil_core::model::CompletionReason::ChildExited,
        child_exit: None,
        wall_time_ms: 1,
        timeout_ms: None,
        max_trace_bytes: 1,
        tracer_version: None,
        tracer_options: Vec::new(),
        platform: runfoil_core::model::Platform {
            os: "linux".into(),
            arch: "x86_64".into(),
        },
    }
}

/// Core CR2: live argv elements the capture cut short get the tail rules for cut text.
/// Without the cut flags the same elements keep the start of the secret, because the cut
/// removed the `@` (URL) or most of the token (token shape).
#[test]
fn live_argv_elements_marked_as_cut_get_the_tail_rules() {
    // The cut left too little of the token for the full token shape (24 characters).
    let short = "PART2tail";
    let argv = vec![
        "git".to_string(),
        format!("https://alice:{M1}"),
        format!("run ghp_{short}"),
        format!("https://bob:{M3}"),
    ];
    let opts = ImportOptions {
        source_kind: SourceKind::LiveCapture,
        live: Some(live_info(argv)),
        ..ImportOptions::default()
    };
    let text: &[u8] = b"1 getpid() = 1\n";
    // Elements 1 and 2 were cut; element 3 was not (a whole URL without `@` is no secret).
    let doc = import_live_reader(text, None, &opts, &[false, true, true]).unwrap();
    check_invariants(&doc);
    let argv = &doc.capture.live.as_ref().unwrap().argv;
    assert_eq!(argv[1], "https://alice:[REDACTED]");
    assert_eq!(argv[2], "run [REDACTED]");
    assert_eq!(argv[3], format!("https://bob:{M3}"));
    assert_eq!(doc.capture.redaction.redacted_values, 2);
    let out = json(&doc);
    assert!(!out.contains(M1) && !out.contains(short));
    // Unmarked, the cut text is kept: what the capture's flags prevent.
    let plain = import_reader(text, None, &opts).unwrap();
    let argv = &plain.capture.live.as_ref().unwrap().argv;
    assert!(argv[1].contains(M1) && argv[2].contains(short), "{argv:?}");
    // The flags are not persisted and do not change the capture ID's inputs.
    assert_eq!(plain.capture.capture_id, doc.capture.capture_id);
}

/// Core CR1: orphaned and mismatched resumed records of the extended-attribute calls (and
/// of pread/pwrite) get whole-record payload redaction, like read and write.
#[test]
fn orphan_and_mismatched_resumes_of_xattr_calls_keep_no_value() {
    let lines = [
        format!("1 <... setxattr resumed>\"{M1}\", 26, 0) = 0\n"),
        format!("2 <... lsetxattr resumed>\"user.k\", \"{M2}\", 26, 0) = 0\n"),
        format!("3 <... fsetxattr resumed>\"{M3}\", 26, XATTR_CREATE) = 0\n"),
        format!("4 <... getxattr resumed>\"{M4}\", 64) = 26\n"),
        format!("5 <... lgetxattr resumed>\"user.k\", \"{M5}\", 64) = 26\n"),
        format!("6 <... fgetxattr resumed>\"{M1}\", 64) = 26\n"),
        format!(
            "7 <... setxattrat resumed>\"user.k\", {{value=\"{M2}\", size=26, flags=0}}, 24) = 0\n"
        ),
        format!("8 <... getxattrat resumed>{{value=\"{M3}\", size=64, flags=0}}, 24) = 26\n"),
        format!("9 <... pread resumed>\"{M4}\", 64, 0) = 26\n"),
        format!("10 <... pwrite resumed>\"{M5}\", 26, 0) = 26\n"),
        // Mismatched: the open call is another syscall.
        format!(
            "11 futex(0x7f, FUTEX_WAIT, 0, NULL <unfinished ...>\n11 <... fgetxattr resumed>\"{M1}\", 64) = 26\n"
        ),
    ];
    let text: String = lines.concat();
    let doc = import(&text);
    let out = json(&doc);
    for m in [M1, M2, M3, M4, M5] {
        assert!(!out.contains(m), "{m} leaked: {out}");
    }
    for e in doc.events.iter().filter(|e| e.name != "futex") {
        assert!(e.redacted, "{}", e.name);
        assert!(e.notes.contains(&"orphan_resume".to_string()), "{}", e.name);
    }
    // Numbers and symbols are kept.
    let fset = event_at_line(&doc, 3);
    assert_eq!(
        fset.args.last(),
        Some(&Arg::Sym {
            v: "XATTR_CREATE".into()
        })
    );
}

/// RP-4: `--redact-home` also rewrites home paths that are not valid UTF-8 (`bytes`
/// arguments), keeping the other bytes; neither the user name nor its hex remains, and the
/// executable path recorded for the process is redacted too.
#[test]
fn home_paths_in_non_utf8_arguments_are_redacted_and_stay_bytes() {
    let text = "100 openat(AT_FDCWD, \"/home/someuser/notes\\377.txt\", O_RDONLY) = -1 ENOENT (No such file or directory)\n\
        100 openat(AT_FDCWD, \"/Users/caf\\303\\251user/x\\376\", O_RDONLY) = 3\n\
        100 execve(\"/home/vexe\\377user/bin/t\", [\"t\", \"/home/someuser/\\377\"], 0x1 /* 0 vars */) = 0\n\
        100 exit_group(0) = ?\n\
        100 +++ exited with 0 +++\n";
    let opts = ImportOptions {
        redaction: RedactionPolicy {
            home_paths: true,
            ..RedactionPolicy::default()
        },
        ..ImportOptions::default()
    };
    let doc = import_bytes(text.as_bytes(), &opts);
    check_invariants(&doc);
    let out = json(&doc);
    for name in ["someuser", "caf\u{e9}user", "vexe"] {
        assert!(!out.contains(name), "{name} kept: {out}");
        assert!(!out.contains(&hex(name.as_bytes())), "{name} kept as hex");
    }
    assert!(!out.contains(&hex("café".as_bytes())));
    assert_eq!(
        doc.events[0].args[1],
        Arg::Bytes {
            hex: hex(b"/home/[USER]/notes\xff.txt"),
            truncated: false
        }
    );
    assert_eq!(
        doc.events[1].args[1],
        Arg::Bytes {
            hex: hex(b"/Users/[USER]/x\xfe"),
            truncated: false
        }
    );
    // A user name that held the only invalid byte leaves valid UTF-8: stored as str.
    assert_eq!(
        doc.events[2].args[0],
        Arg::Str {
            v: "/home/[USER]/bin/t".into(),
            truncated: false
        }
    );
    assert_eq!(
        doc.processes[0].executable.as_deref(),
        Some("/home/[USER]/bin/t")
    );
    match &doc.events[2].args[1] {
        Arg::Array { v, .. } => assert_eq!(
            v[1],
            Arg::Bytes {
                hex: hex(b"/home/[USER]/\xff"),
                truncated: false
            }
        ),
        other => panic!("{other:?}"),
    }
    // Without --redact-home the bytes are kept as recorded.
    let plain = import(text);
    assert_eq!(
        plain.events[0].args[1],
        Arg::Bytes {
            hex: hex(b"/home/someuser/notes\xff.txt"),
            truncated: false
        }
    );
}

const F3_1: &str = "RUNFOIL_DUMMY_SECRET_F3_1";
const F3_2: &str = "RUNFOIL_DUMMY_SECRET_F3_2";
const F3_3: &str = "RUNFOIL_DUMMY_SECRET_F3_3";
const F3_4: &str = "RUNFOIL_DUMMY_SECRET_F3_4";
const F3_5: &str = "RUNFOIL_DUMMY_SECRET_F3_5";
const F3_6: &str = "RUNFOIL_DUMMY_SECRET_F3_6";
const F3_7: &str = "RUNFOIL_DUMMY_SECRET_F3_7";
const F3_8: &str = "RUNFOIL_DUMMY_SECRET_F3_8";

/// Output of the traced program interleaved into the record of the call that wrote it
/// (strace and the program writing to the same stream): the echoed copy is glued to the
/// last argument, may split into extra arguments, or ends a cut-short line.
#[test]
fn tracee_output_interleaved_into_a_payload_record_is_redacted() {
    let text = format!(
        concat!(
            "100 write(2, \"plain {a}\", 31plain {a}) = 31 <0.000010>\n",
            "100 write(2, \"x, {b}\", 28x, {b}) = 28\n",
            "100 writev(2, [{{iov_base=\"{c}\", iov_len=25}}], 1{c}) = 25\n",
            "100 write(2, \"z {a}\\n\", 28z {a}\n",
            ") = 28\n",
            "100 sendto(3, \"{c}\", 25, 0, NULL, 0{c}) = 25\n",
        ),
        a = F3_1,
        b = F3_2,
        c = F3_3,
    );
    let doc = import(&text);
    let out = json(&doc);
    for m in [F3_1, F3_2, F3_3] {
        assert!(!out.contains(m), "{m} kept");
    }
    let e = event_at_line(&doc, 1);
    assert_eq!(e.args.len(), 3);
    assert_eq!(e.args[0], Arg::Int { v: 2 });
    assert_eq!(
        e.args[2],
        Arg::Redacted {
            reason: "payload".into(),
            len: None
        }
    );
    // Arguments past `write`'s three are payload whatever their form (here a symbol).
    let e = event_at_line(&doc, 2);
    assert_eq!(e.args.len(), 4);
    assert!(
        e.args[2..]
            .iter()
            .all(|a| matches!(a, Arg::Redacted { reason, .. } if reason == "payload"))
    );
    // Well-formed payload records are unchanged.
    let doc = import("1 write(1, \"hello\\n\", 6) = 6\n1 read(0, \"\", 4096) = 0\n");
    assert_eq!(doc.events[0].args[2], Arg::Int { v: 6 });
    assert_eq!(doc.events[1].args[2], Arg::Int { v: 4096 });
    assert_eq!(doc.capture.redaction.redacted_values, 2);
    // Without payload redaction the rule does not apply.
    let opts = ImportOptions {
        redaction: RedactionPolicy {
            payloads: false,
            ..RedactionPolicy::default()
        },
        ..ImportOptions::default()
    };
    let doc = import_bytes(b"1 write(2, \"ab\", 2ab) = 2\n", &opts);
    check_invariants(&doc);
    assert_eq!(doc.events[0].args[2], Arg::Expr { v: "2ab".into() });
}

#[test]
fn socket_option_values_printed_as_text_are_payload() {
    let text = format!(
        concat!(
            "1 setsockopt(3, SOL_TCP, TCP_MD5SIG, \"{a}\", 25) = 0\n",
            "1 setsockopt(3, SOL_TCP, TCP_MD5SIG, {{tcpm_keylen=25, tcpm_key=\"{a}\"}}, 216) = 0\n",
            "1 getsockopt(3, SOL_SOCKET, SO_BINDTODEVICE, \"{a}\", [25]) = 0\n",
            "1 setsockopt(3, SOL_SOCKET, SO_REUSEADDR, [1], 4) = 0\n",
        ),
        a = F3_4,
    );
    let doc = import(&text);
    assert!(!json(&doc).contains(F3_4));
    assert_eq!(doc.events[0].args[3], payload(F3_4.len()));
    assert_eq!(doc.events[0].args[4], Arg::Int { v: 25 });
    assert_eq!(doc.events[2].args[3], payload(F3_4.len()));
    assert!(doc.events[..3].iter().all(|e| e.redacted));
    // Numeric option values are kept.
    assert!(!doc.events[3].redacted);
    assert_eq!(
        doc.events[3].args[3],
        Arg::Array {
            v: vec![Arg::Int { v: 1 }],
            truncated: false
        }
    );
    assert_eq!(doc.capture.redaction.redacted_values, 3);
}

/// An orphan `<... execve resumed>` fragment carrying arguments: its argument vector and
/// environment are not at execve's positions, so the importer applies the argv and
/// environment rules to every array of the fragment.
#[test]
fn orphan_exec_fragments_get_the_argv_and_environment_rules() {
    let text = format!(
        concat!(
            "9001 execve(\"/usr/bin/a\", [\"a\"], 0x7ffc0000 /* 3 vars */) = 0\n",
            "9002 <... execve resumed>, [\"app\", \"--password\", \"{a}\"], [\"MYVAR={b}\"]) = 0\n",
            "9003 <... execveat resumed>, [\"app\", \"--token\", \"{c}\"], [\"OTHER={d}\"], 0) = 0\n",
            "9004 execve(\"/bin/x\",  <unfinished ...>\n",
            "9004 <... execveat resumed>, [\"x\", \"--password\", \"{a}\"], [\"K={b}\"]) = 0\n",
        ),
        a = F3_5,
        b = F3_6,
        c = F3_7,
        d = F3_8,
    );
    let doc = import(&text);
    let out = json(&doc);
    for m in [F3_5, F3_6, F3_7, F3_8] {
        assert!(!out.contains(m), "{m} kept");
    }
    let e = event_at_line(&doc, 2);
    assert!(e.notes.contains(&"orphan_resume".to_string()));
    assert!(e.redacted);
    assert_eq!(
        e.args[0],
        Arg::Array {
            v: vec![
                Arg::Str {
                    v: "app".into(),
                    truncated: false
                },
                Arg::Str {
                    v: "--password".into(),
                    truncated: false
                },
                Arg::Str {
                    v: "[REDACTED]".into(),
                    truncated: false
                },
            ],
            truncated: false
        }
    );
    assert_eq!(
        e.args[1],
        Arg::Array {
            v: vec![Arg::Str {
                v: "MYVAR=[REDACTED]".into(),
                truncated: false
            }],
            truncated: false
        }
    );
    // A paired exec keeps its positional rules (control).
    let doc = import(&format!(
        "1 execve(\"/bin/app\", [\"app\", \"--password\", \"{F3_5}\"], [\"MYVAR={F3_6}\"]) = 0\n"
    ));
    assert!(!json(&doc).contains(F3_5));
    assert!(!json(&doc).contains(F3_6));
}
