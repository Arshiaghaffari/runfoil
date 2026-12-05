//! The acceptance checks for mission items 1 to 6.

use crate::argv;
use crate::harness::{
    CHANGED, Capture, Ctx, GOOD, PRODUCT, RENAMED_PRODUCT, RENUMBERED, arr, class_suffix, code_str,
    ensure, q, s, short, span_lines, u,
};
use crate::lines;
use crate::scan;
use crate::tamper;
use crate::util::{self, find_qrefs, md_unescape, sha256_hex, write_private};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The three packaged fixtures: (key, file name, evidence file name).
const FIXTURES: [(&str, &str, &str); 3] = [
    ("good", GOOD, "good.json"),
    ("changed", CHANGED, "changed.json"),
    ("renumbered", RENUMBERED, "renumbered.json"),
];

/// A `--max-line-bytes` value other than the default that still keeps every fixture line
/// (the longest is a few hundred bytes), so the same events are imported.
const OTHER_MAX_LINE_BYTES: &str = "65535";

/// Paths of the generated hostile-text input, as they must decode from the evidence:
/// bidirectional override, zero-width space, C1 CSI, byte order mark, tag character, line
/// separator, soft hyphen, DEL and ESC. All benign file names under a made-up directory.
const HOSTILE_PATHS: [&str; 3] = [
    "/srv/runfoil-acceptance/\u{202e}gpj.txt",
    "/srv/runfoil-acceptance/zw\u{200b}sp-c1\u{9b}31m-bom\u{feff}-tag\u{e0041}-ls\u{2028}-shy\u{ad}-del\u{7f}-esc\u{1b}[2J",
    "/srv/runfoil-acceptance/raw\u{202e}\u{200b}\u{2066}iso\u{2069}.conf",
];

/// The generated hostile-text trace (strace syntax). The first two paths use strace's octal
/// escapes, the third carries the characters as raw UTF-8 bytes.
fn hostile_trace() -> String {
    [
        r#"5100  1733500000.100000 execve("/usr/bin/true", ["true"], 0x7ffd5e8a1b20 /* 3 vars */) = 0 <0.000100>"#,
        r#"5100  1733500000.100100 openat(AT_FDCWD, "/srv/runfoil-acceptance/\342\200\256gpj.txt", O_RDONLY|O_CLOEXEC) = 3</srv/runfoil-acceptance/\342\200\256gpj.txt> <0.000010>"#,
        r#"5100  1733500000.100200 close(3</srv/runfoil-acceptance/\342\200\256gpj.txt>) = 0 <0.000005>"#,
        r#"5100  1733500000.100300 openat(AT_FDCWD, "/srv/runfoil-acceptance/zw\342\200\213sp-c1\302\23331m-bom\357\273\277-tag\363\240\201\201-ls\342\200\250-shy\302\255-del\177-esc\33[2J", O_RDONLY) = -1 ENOENT (No such file or directory) <0.000010>"#,
        "5100  1733500000.100400 openat(AT_FDCWD, \"/srv/runfoil-acceptance/raw\u{202e}\u{200b}\u{2066}iso\u{2069}.conf\", O_RDONLY) = -1 ENOENT (No such file or directory) <0.000010>",
        r#"5100  1733500000.100500 exit_group(0) = ?"#,
        r#"5100  1733500000.100600 +++ exited with 0 +++"#,
    ]
    .iter()
    .map(|l| format!("{l}\n"))
    .collect()
}

/// Every raw dangerous character other than the structural line feed in `bytes` (which must
/// be UTF-8), as `U+XXXX` at its byte offset; at most eight are listed.
fn raw_dangerous(bytes: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_string())?;
    Ok(text
        .char_indices()
        .filter(|(_, c)| *c != '\n' && util::is_dangerous(*c))
        .take(8)
        .map(|(i, c)| format!("U+{:04X} at byte {i}", u32::from(c)))
        .collect())
}

/// Every string inside a JSON value (keys excluded).
fn json_strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => a.iter().for_each(|x| json_strings(x, out)),
        Value::Object(o) => o.values().for_each(|x| json_strings(x, out)),
        _ => {}
    }
}

impl Ctx {
    /// Run every check. Independent checks always run; a check whose prerequisite failed
    /// fails with a reason that names the prerequisite.
    pub fn run_all(&mut self) {
        self.item1();
        self.item2_verify_and_resolve();
        self.item3();
        self.item2_pid_separation();
        self.item4();
        self.item5();
        self.item6();
        self.check(
            5,
            "M5-SECRET-SCAN",
            "no persisted or rendered artifact contains the dummy secret or another secret value from the fixtures' secret lines",
            Ctx::secret_scan,
        );
    }

    // ----------------------------------------------------------------- item 1

    fn item1(&mut self) {
        for (key, fixture, evidence) in FIXTURES {
            let id = format!("M1-IMPORT-{}", key.to_uppercase());
            let desc = format!(
                "import {fixture}: exit 0, evidence and manifest created with mode 0600, manifest digest matches the file"
            );
            self.check(1, &id, &desc, |c| {
                let path = c.fixture_path(fixture);
                c.import(key, &path, evidence)
            });
        }
        for (key, fixture) in [("good", GOOD), ("changed", CHANGED)] {
            let id = format!("M1-LABELS-{}", key.to_uppercase());
            let desc = format!(
                "every hand-labelled observation of {fixture} resolves to one event at exactly the labelled line(s) with the labelled syscall, outcome, errno and target"
            );
            self.check(1, &id, &desc, |c| c.labels_check(key, fixture));
        }
        self.check(
            1,
            "M1-ROOT-EXIT",
            "the root process exit record of every imported fixture matches root_exit_code in labels.json",
            Ctx::root_exit_check,
        );
    }

    fn labels_check(&mut self, key: &str, fixture: &str) -> Result<String, String> {
        let cap = self.cap(key)?;
        let labels = self.fixture_labels(fixture)?;
        let obs = arr(&labels, "/observations");
        ensure(
            !obs.is_empty(),
            format!("labels.json has no observations for {fixture}"),
        )?;
        let mut ok = Vec::new();
        let mut bad = Vec::new();
        for o in obs {
            match resolve_observation(&cap, o) {
                Ok(t) => ok.push(t),
                Err(e) => bad.push(e),
            }
        }
        if !bad.is_empty() {
            return Err(format!(
                "{} of {} observations did not resolve exactly: {}",
                bad.len(),
                obs.len(),
                bad.join("; ")
            ));
        }
        Ok(format!(
            "{}/{} resolved: {}",
            ok.len(),
            obs.len(),
            ok.join(", ")
        ))
    }

    fn root_exit_check(&mut self) -> Result<String, String> {
        let mut shown = Vec::new();
        let mut bad = Vec::new();
        for (key, fixture, _) in FIXTURES {
            let labels = self.fixture_labels(fixture)?;
            let Some(want) = labels.get("root_exit_code").and_then(Value::as_i64) else {
                bad.push(format!("{fixture}: no root_exit_code label"));
                continue;
            };
            let cap = match self.cap(key) {
                Ok(c) => c,
                Err(e) => {
                    bad.push(e);
                    continue;
                }
            };
            let Some(root) = cap.root_process() else {
                bad.push(format!("{key}: no root process"));
                continue;
            };
            let kind = s(root, "/exit/kind");
            let code = root.pointer("/exit/code").and_then(Value::as_i64);
            let event = s(root, "/exit/event").unwrap_or("");
            let exit_ev = cap.event(event);
            let ev_ok = exit_ev
                .is_some_and(|e| s(e, "/kind") == Some("exited") || s(e, "/kind") == Some("exit"));
            if kind == Some("exited") && code == Some(want) && ev_ok {
                let line = exit_ev.map(span_lines).unwrap_or_default();
                shown.push(format!(
                    "{key} {} exited {want} ({event} line {:?})",
                    s(root, "/id").unwrap_or("?"),
                    line
                ));
            } else {
                bad.push(format!(
                    "{key}: root exit {kind:?} {code:?} (event {event}), labelled {want}"
                ));
            }
        }
        if bad.is_empty() {
            Ok(shown.join("; "))
        } else {
            Err(bad.join("; "))
        }
    }

    // ----------------------------------------------------------------- item 2

    fn item2_verify_and_resolve(&mut self) {
        for (key, fixture, _) in FIXTURES {
            let id = format!("M2-VERIFY-{}", key.to_uppercase());
            let desc = format!(
                "runfoil verify on the {fixture} evidence (text and --format json): exit 0, status pass, integrity and structure pass"
            );
            self.check(2, &id, &desc, |c| c.verify_check(key));
        }
        self.check(
            2,
            "M2-ID-OPTIONS",
            "the capture ID binds the parse options: re-importing the good fixture with the same options gives the same capture ID, with a different --max-line-bytes a different one (same events, both verify)",
            Ctx::id_options,
        );
        self.check(
            2,
            "M2-HARDENED-EVIDENCE",
            "an input whose paths carry bidirectional, zero-width, C1, BOM, tag, separator and control characters is persisted as evidence and manifest without any raw dangerous character; verify passes and the paths decode to the original text",
            Ctx::hardened_evidence,
        );
        self.check(
            2,
            "M2-RESOLVE-SUPPORTING",
            "every supporting event ID reported by diagnose resolves via runfoil inspect to spans and raw lines identical to the fixture bytes",
            Ctx::resolve_supporting,
        );
        self.check(
            2,
            "M2-RESOLVE-PAIR",
            "the unfinished/resumed wait4 calls resolve to one event whose two spans are exactly the labelled fixture line pair",
            Ctx::resolve_pairs,
        );
    }

    fn verify_check(&mut self, key: &str) -> Result<String, String> {
        let cap = self.cap(key)?;
        let t = self.run_expect(argv!["verify", &cap.evidence], 0)?;
        ensure(
            t.stdout_text().contains("PASS"),
            "verify text output does not say PASS",
        )?;
        let o = self.run_expect(argv!["verify", &cap.evidence, "--format", "json"], 0)?;
        let v = self.json_of(&o, Some("verify"), &format!("verify {key}"))?;
        let digest = sha256_hex(&cap.bytes);
        ensure(
            s(&v, "/format") == Some("runfoil-verify"),
            "not a runfoil-verify report",
        )?;
        ensure(
            s(&v, "/status") == Some("pass")
                && s(&v, "/integrity/status") == Some("pass")
                && s(&v, "/structure/status") == Some("pass"),
            format!(
                "status {}, integrity {}, structure {}",
                q(s(&v, "/status")),
                q(s(&v, "/integrity/status")),
                q(s(&v, "/structure/status"))
            ),
        )?;
        ensure(
            s(&v, "/capture_id") == Some(cap.id.as_str())
                && s(&v, "/evidence/sha256") == Some(digest.as_str())
                && u(&v, "/errors_total") == Some(0),
            "capture ID, digest or error count differ from the evidence",
        )?;
        Ok(format!(
            "text exit 0 (PASS); json exit 0: status pass, integrity pass, structure pass, completeness {}, provenance {}; sha256 {}... matches the file",
            s(&v, "/completeness/status").unwrap_or("?"),
            s(&v, "/provenance/status").unwrap_or("?"),
            short(&digest)
        ))
    }

    fn id_options(&mut self) -> Result<String, String> {
        let good = self.cap("good")?;
        let longest = good
            .lines
            .iter()
            .map(|l| l.end - l.start)
            .max()
            .unwrap_or(0);
        let other: usize = OTHER_MAX_LINE_BYTES.parse().unwrap_or(0);
        ensure(
            longest < other,
            format!("a fixture line has {longest} bytes, not below --max-line-bytes {other}"),
        )?;
        let path = self.fixture_path(GOOD);
        self.import("good-again", &path, "good-again.json")?;
        self.import_with(
            "good-max-line",
            &path,
            "good-max-line.json",
            &["--max-line-bytes", OTHER_MAX_LINE_BYTES],
        )?;
        let again = self.cap("good-again")?;
        let other_opts = self.cap("good-max-line")?;
        ensure(
            again.id == good.id,
            format!(
                "the same bytes with the same options gave {} and {}",
                good.id, again.id
            ),
        )?;
        ensure(
            other_opts.id != good.id,
            format!(
                "--max-line-bytes {OTHER_MAX_LINE_BYTES} gave the same capture ID {} as the default",
                good.id
            ),
        )?;
        let ids = |c: &Capture| -> Vec<String> {
            c.events()
                .iter()
                .filter_map(|e| s(e, "/id").map(str::to_string))
                .collect()
        };
        ensure(
            ids(&other_opts) == ids(&good),
            "the other --max-line-bytes import has different events (a fixture line was dropped)",
        )?;
        for cap in [&again, &other_opts] {
            let (code, v) = self.verify_json(
                &self.out.join(&cap.evidence),
                &format!("verify {}", cap.key),
            )?;
            ensure(
                code == Some(0) && s(&v, "/status") == Some("pass"),
                format!(
                    "verify {}: exit {}, status {}, classes {:?}",
                    cap.evidence,
                    code_str(code),
                    q(s(&v, "/status")),
                    Ctx::error_classes(&v)
                ),
            )?;
        }
        Ok(format!(
            "default options: {} twice; --max-line-bytes {OTHER_MAX_LINE_BYTES}: {}; {} events each; both verify",
            good.id,
            other_opts.id,
            ids(&good).len()
        ))
    }

    fn hardened_evidence(&mut self) -> Result<String, String> {
        let path = self.inputs.join("hostile-text.strace");
        write_private(&path, hostile_trace().as_bytes())
            .map_err(|e| format!("cannot write the hostile input: {e}"))?;
        self.import("hostile", &path, "hostile.json")?;
        let cap = self.cap("hostile")?;
        let manifest = self.read_out(&format!("{}.manifest.json", cap.evidence))?;
        for (name, bytes) in [("evidence", &cap.bytes), ("manifest", &manifest)] {
            let raw = raw_dangerous(bytes).map_err(|e| format!("{name}: {e}"))?;
            ensure(
                raw.is_empty(),
                format!(
                    "{name} contains raw dangerous characters: {}",
                    raw.join(", ")
                ),
            )?;
        }
        let mut strings = Vec::new();
        json_strings(&cap.doc, &mut strings);
        let missing: Vec<usize> = HOSTILE_PATHS
            .iter()
            .enumerate()
            .filter(|(_, p)| !strings.contains(p))
            .map(|(i, _)| i + 1)
            .collect();
        ensure(
            missing.is_empty(),
            format!("hostile path(s) {missing:?} do not decode from the evidence unchanged"),
        )?;
        let escaped = String::from_utf8_lossy(&cap.bytes)
            .matches("\\u202e")
            .count();
        ensure(
            escaped > 0,
            "the evidence holds no \\u202e escape; the check would prove nothing",
        )?;
        let (code, v) = self.verify_json(&self.out.join(&cap.evidence), "verify hostile")?;
        ensure(
            code == Some(0) && s(&v, "/status") == Some("pass"),
            format!(
                "verify: exit {}, status {}, classes {:?}",
                code_str(code),
                q(s(&v, "/status")),
                Ctx::error_classes(&v)
            ),
        )?;
        Ok(format!(
            "{}: {} evidence bytes and {} manifest bytes without raw dangerous characters; {} \\u202e escapes; {} planted paths decode unchanged; verify pass",
            cap.id,
            cap.bytes.len(),
            manifest.len(),
            escaped,
            HOSTILE_PATHS.len()
        ))
    }

    fn resolve_supporting(&mut self) -> Result<String, String> {
        let mut parts = Vec::new();
        let mut total = 0;
        for key in ["changed", "good"] {
            let cap = self.cap(key)?;
            let d = self.diagnose(key)?;
            let mut ids = BTreeSet::new();
            for f in arr(&d, "/findings") {
                for e in arr(f, "/supporting_events") {
                    ids.insert(e.as_str().unwrap_or_default().to_string());
                }
                for sym in arr(f, "/symptoms") {
                    for e in arr(sym, "/events") {
                        ids.insert(e.as_str().unwrap_or_default().to_string());
                    }
                }
            }
            let mut ids: Vec<String> = ids.into_iter().collect();
            ids.sort_by_key(|i| i.trim_start_matches('e').parse::<u64>().unwrap_or(u64::MAX));
            let mut shown = Vec::new();
            for id in &ids {
                shown.push(self.resolve_via_inspect(&cap, id)?);
            }
            total += ids.len();
            parts.push(format!("{key}: {}", shown.join(", ")));
        }
        ensure(total > 0, "diagnose reported no supporting events at all")?;
        Ok(format!(
            "{total} IDs resolved (inspect JSON spans = evidence spans = raw line offsets; --source text = raw bytes): {}",
            parts.join("; ")
        ))
    }

    fn resolve_pairs(&mut self) -> Result<String, String> {
        let mut shown = Vec::new();
        for (key, fixture) in [("good", GOOD), ("changed", CHANGED)] {
            let cap = self.cap(key)?;
            let labels = self.fixture_labels(fixture)?;
            for o in arr(&labels, "/observations") {
                let want: Vec<u64> = arr(o, "/lines").iter().filter_map(Value::as_u64).collect();
                if want.len() != 2 {
                    continue;
                }
                let evs = cap.events_on_line(want[0]);
                let [ev] = evs.as_slice() else {
                    return Err(format!("{key}: {} events on line {}", evs.len(), want[0]));
                };
                let id = s(ev, "/id").unwrap_or_default().to_string();
                ensure(
                    span_lines(ev) == want,
                    format!(
                        "{key} {id}: spans on lines {:?}, labelled {want:?}",
                        span_lines(ev)
                    ),
                )?;
                ensure(
                    s(ev, "/name") == o.get("syscall").and_then(Value::as_str),
                    format!("{key} {id}: syscall differs from the label"),
                )?;
                shown.push(format!("{key} {}", self.resolve_via_inspect(&cap, &id)?));
            }
        }
        ensure(
            !shown.is_empty(),
            "labels.json has no unfinished/resumed line pair",
        )?;
        Ok(format!("{} pairs: {}", shown.len(), shown.join(", ")))
    }

    // ------------------------------------------------- item 2: PID separation

    fn item2_pid_separation(&mut self) {
        self.check(
            2,
            "M2-PID-VARIANT",
            "a variant of the changed fixture with its PIDs rewritten to the good fixture's PIDs imports as a separate capture",
            Ctx::pid_variant,
        );
        self.check(
            2,
            "M2-PID-DIFF",
            "diff good vs PID variant: every qualified reference on each side points into that side's capture and resolves there",
            Ctx::pid_diff,
        );
        self.check(
            2,
            "M2-PID-BASELINE",
            "baseline compare of the PID variant cites only the observed capture and reports the same deviations as the changed run",
            Ctx::pid_baseline,
        );
        self.check(
            2,
            "M2-PID-DIAGNOSIS",
            "diagnosis and Markdown report of the PID variant cite only events of that capture",
            Ctx::pid_diagnosis,
        );
        self.check(
            2,
            "M2-PID-HISTORIES",
            "no process record of either capture contains events of the other, although both captures use the same PIDs",
            Ctx::pid_histories,
        );
        self.check(
            2,
            "M2-PID-FOREIGN-REF",
            "runfoil inspect refuses an event reference qualified with the other capture's ID",
            Ctx::pid_foreign_ref,
        );
    }

    fn pid_variant(&mut self) -> Result<String, String> {
        let good = self.cap("good")?;
        let changed = self.cap("changed")?;
        let from = lines::tasks_in_order(&changed.raw);
        let to = lines::tasks_in_order(&good.raw);
        ensure(
            !from.is_empty() && from.len() == to.len(),
            format!("task lists differ in length: changed {from:?}, good {to:?}"),
        )?;
        let map: Vec<(String, String)> = from
            .iter()
            .zip(&to)
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let text = String::from_utf8(changed.raw.clone())
            .map_err(|_| "changed fixture is not UTF-8".to_string())?;
        let (variant, replaced) = util::replace_number_tokens(&text, &map);
        ensure(
            lines::tasks_in_order(variant.as_bytes()) == to,
            "the rewritten variant does not use the good fixture's PIDs",
        )?;
        let path = self.inputs.join("notewell-changed-pidswap.strace");
        write_private(&path, variant.as_bytes())
            .map_err(|e| format!("cannot write variant: {e}"))?;
        let imported = self.import("pidswap", &path, "pidswap.json")?;
        let pid = self.cap("pidswap")?;
        ensure(
            pid.id != good.id,
            "the PID variant got the good capture's ID",
        )?;
        let pids = |c: &Capture| -> Vec<u64> {
            c.processes().iter().filter_map(|p| u(p, "/pid")).collect()
        };
        ensure(
            pids(&pid) == pids(&good),
            format!(
                "process PIDs {:?} differ from the good capture's {:?}",
                pids(&pid),
                pids(&good)
            ),
        )?;
        Ok(format!(
            "PIDs {from:?} -> {to:?} ({replaced} tokens); process PIDs {:?} in both; captures {} (good) and {} (variant); import: {imported}",
            pids(&pid),
            good.id,
            pid.id
        ))
    }

    fn pid_diff(&mut self) -> Result<String, String> {
        let good = self.cap("good")?;
        let pid = self.cap("pidswap")?;
        let o = self.run_expect(
            argv!["diff", &good.evidence, &pid.evidence, "--format", "json"],
            1,
        )?;
        let v = self.json_of(&o, Some("diff"), "diff good pidswap")?;
        self.save("diff-good-pidswap.json", &o.stdout)?;
        ensure(
            s(&v, "/left/capture_id") == Some(good.id.as_str())
                && s(&v, "/right/capture_id") == Some(pid.id.as_str()),
            "diff sides name the wrong captures",
        )?;
        let (left, right) = side_refs(&v, &["added", "removed", "modified"], "left", "right");
        for r in &left {
            good.resolve_qref(r)
                .map_err(|e| format!("left side: {e}"))?;
        }
        for r in &right {
            pid.resolve_qref(r)
                .map_err(|e| format!("right side: {e}"))?;
        }
        ensure(
            !left.is_empty() && !right.is_empty(),
            "diff cites no events on one side",
        )?;
        let all = find_qrefs(&o.stdout_text());
        ensure(
            all.len() == left.len() + right.len(),
            format!(
                "{} references in the output, {} attributed to a side",
                all.len(),
                left.len() + right.len()
            ),
        )?;
        let want_left = format!("exited {}", self.root_exit_label(GOOD)?);
        let want_right = format!("exited {}", self.root_exit_label(CHANGED)?);
        let root_role = role_of_root(&good);
        let exits = arr(&v, "/exits")
            .iter()
            .find(|e| s(e, "/role") == Some(root_role.as_str()))
            .ok_or("diff has no exit entry for the root role")?;
        ensure(
            arr(exits, "/left") == [Value::from(want_left.as_str())]
                && arr(exits, "/right") == [Value::from(want_right.as_str())],
            format!(
                "root exits are not kept apart (expected left {want_left}, right {want_right})"
            ),
        )?;
        Ok(format!(
            "exit 1; {} left refs all {}, {} right refs all {}, all resolve; root exits left {want_left} / right {want_right}",
            left.len(),
            good.id,
            right.len(),
            pid.id
        ))
    }

    fn pid_baseline(&mut self) -> Result<String, String> {
        let pid = self.cap("pidswap")?;
        let changed = self.cap("changed")?;
        ensure(
            self.out.join("baseline.json").is_file(),
            "no baseline (see M3-BASELINE-CREATE)",
        )?;
        let o = self.run_expect(
            argv![
                "baseline",
                "compare",
                "baseline.json",
                &pid.evidence,
                "--format",
                "json"
            ],
            1,
        )?;
        let v = self.json_of(&o, None, "baseline compare pidswap")?;
        self.save("baseline-compare-pidswap.json", &o.stdout)?;
        ensure(
            s(&v, "/observed/capture_id") == Some(pid.id.as_str()),
            "observed capture ID is wrong",
        )?;
        let refs = find_qrefs(&o.stdout_text());
        ensure(!refs.is_empty(), "the comparison cites no events")?;
        for r in &refs {
            pid.resolve_qref(&format!("{}:{}", r.capture_id, r.event_id))?;
        }
        let key = |d: &Value| {
            format!(
                "{}|{}|{}|{}|{}",
                s(d, "/category").unwrap_or(""),
                s(d, "/kind").unwrap_or(""),
                s(d, "/actor").unwrap_or(""),
                s(d, "/op").unwrap_or(""),
                s(d, "/target").unwrap_or("")
            )
        };
        let mine: BTreeSet<String> = arr(&v, "/deviations").iter().map(key).collect();
        let o2 = self.run_expect(
            argv![
                "baseline",
                "compare",
                "baseline.json",
                &changed.evidence,
                "--format",
                "json"
            ],
            1,
        )?;
        let v2 = self.json_of(&o2, None, "baseline compare changed")?;
        let theirs: BTreeSet<String> = arr(&v2, "/deviations").iter().map(key).collect();
        ensure(
            mine == theirs,
            "the PID variant's deviations differ from the changed run's (PIDs must not matter)",
        )?;
        let want = format!("exited {}", self.root_exit_label(CHANGED)?);
        let root_role = role_of_root(&pid);
        let exits = arr(&v, "/exits")
            .iter()
            .find(|e| s(e, "/role") == Some(root_role.as_str()))
            .ok_or("no exit entry for the root role")?;
        ensure(
            arr(exits, "/observed") == [Value::from(want.as_str())],
            format!("observed root exit is not only '{want}'"),
        )?;
        Ok(format!(
            "exit 1; {} references, all {} and resolvable; {} deviations, identical to the changed run's; observed root exit {want} only",
            refs.len(),
            pid.id,
            mine.len()
        ))
    }

    fn pid_diagnosis(&mut self) -> Result<String, String> {
        let pid = self.cap("pidswap")?;
        let d = self.diagnose("pidswap")?;
        let dc = self.diagnose("changed")?;
        let mut n = 0;
        for f in arr(&d, "/findings") {
            for e in arr(f, "/supporting_events").iter().chain(
                arr(f, "/symptoms")
                    .iter()
                    .flat_map(|sym| arr(sym, "/events").iter()),
            ) {
                pid.resolve_local(e.as_str().unwrap_or_default())?;
                n += 1;
            }
        }
        let ids = |d: &Value| -> Vec<String> {
            arr(d, "/findings")
                .iter()
                .filter_map(|f| s(f, "/id").map(str::to_string))
                .collect()
        };
        ensure(
            ids(&d) == ids(&dc),
            "PID variant findings differ from the changed run's",
        )?;
        let top = arr(&d, "/findings").first().ok_or("no findings")?;
        let last = arr(top, "/supporting_events")
            .last()
            .and_then(Value::as_str)
            .ok_or("top finding has no supporting events")?;
        let code = self.root_exit_label(CHANGED)?;
        let (ev, _) = pid.resolve_local(last)?;
        ensure(
            s(ev, "/kind") == Some("exit")
                && arr(ev, "/args").first().and_then(|a| a.get("v")) == Some(&Value::from(code)),
            format!(
                "the termination cited by the top finding ({last}) is not this capture's exit {code}"
            ),
        )?;
        let o = self.run_expect(
            argv![
                "report",
                &pid.evidence,
                "--format",
                "markdown",
                "-o",
                "report-pidswap.md"
            ],
            0,
        )?;
        ensure(o.stdout.is_empty(), "report -o wrote to standard output")?;
        let md = String::from_utf8_lossy(&self.read_out("report-pidswap.md")?).into_owned();
        let refs = find_qrefs(&md);
        ensure(!refs.is_empty(), "the report cites no events")?;
        for r in &refs {
            let (_, lines) = pid.resolve_qref(&format!("{}:{}", r.capture_id, r.event_id))?;
            if let Some(l) = r.line {
                ensure(
                    lines.first() == Some(&l),
                    format!(
                        "{}:{} annotated line {l}, event is on {lines:?}",
                        r.capture_id, r.event_id
                    ),
                )?;
            }
        }
        Ok(format!(
            "diagnosis capture {}; {n} cited events resolve in it; findings {:?} as in the changed run; top finding's termination {last} is exit {code}; report: {} qualified refs, all {}",
            pid.id,
            ids(&d),
            refs.len(),
            pid.id
        ))
    }

    fn pid_histories(&mut self) -> Result<String, String> {
        let mut shown = Vec::new();
        let good = self.cap("good")?;
        let pid = self.cap("pidswap")?;
        for cap in [&good, &pid] {
            // Every event's spans match this capture's own raw input bytes.
            for e in cap.events() {
                cap.resolve_local(s(e, "/id").unwrap_or_default())
                    .map_err(|err| format!("{}: {err}", cap.key))?;
            }
            for p in cap.processes() {
                let pid_id = s(p, "/id").unwrap_or("?");
                let tasks: Vec<u64> = arr(p, "/tasks").iter().filter_map(Value::as_u64).collect();
                let own: BTreeSet<u64> = cap
                    .events()
                    .iter()
                    .filter(|e| s(e, "/process") == Some(pid_id))
                    .flat_map(span_lines)
                    .collect();
                let expected: BTreeSet<u64> = cap
                    .lines
                    .iter()
                    .filter(|l| {
                        lines::task_of_line(&cap.raw[l.start..l.end])
                            .is_some_and(|t| tasks.contains(&t))
                    })
                    .map(|l| l.line)
                    .collect();
                ensure(
                    own == expected,
                    format!(
                        "{} {pid_id}: events cover lines {own:?}, its tasks' lines are {expected:?}",
                        cap.key
                    ),
                )?;
                let mut refs: Vec<&str> = Vec::new();
                for ptr in ["/first_event", "/last_event", "/exit/event"] {
                    refs.extend(s(p, ptr));
                }
                refs.extend(arr(p, "/exec_events").iter().filter_map(Value::as_str));
                for r in refs {
                    let ev = cap.event(r).ok_or_else(|| {
                        format!(
                            "{} {pid_id}: reference {r} is not an event of {}",
                            cap.key, cap.id
                        )
                    })?;
                    ensure(
                        s(ev, "/process") == Some(pid_id),
                        format!("{} {pid_id}: {r} belongs to another process", cap.key),
                    )?;
                }
                if let Some(pe) = s(p, "/parent/event") {
                    ensure(
                        cap.event(pe).is_some(),
                        format!("{} {pid_id}: parent event {pe} missing", cap.key),
                    )?;
                }
                shown.push(format!(
                    "{} {pid_id} pid {} {} lines exit {}",
                    cap.key,
                    u(p, "/pid").unwrap_or(0),
                    own.len(),
                    p.pointer("/exit/code")
                        .map(Value::to_string)
                        .unwrap_or_else(|| "?".into())
                ));
            }
            // The export of each capture tags every process and event record with its own
            // capture ID.
            let file = format!("export-{}-pidcheck.jsonl", cap.key);
            let o = self.run_expect(argv!["export", &cap.evidence, "-o", &file], 0)?;
            ensure(o.stdout.is_empty(), "export -o wrote to standard output")?;
            let text = String::from_utf8_lossy(&self.read_out(&file)?).into_owned();
            for (i, line) in text.lines().enumerate() {
                let v: Value = serde_json::from_str(line)
                    .map_err(|e| format!("{file} line {}: {e}", i + 1))?;
                ensure(
                    s(&v, "/capture_id") == Some(cap.id.as_str()),
                    format!("{file} line {} has another capture ID", i + 1),
                )?;
                if let Some(r) = s(&v, "/ref") {
                    ensure(
                        r.starts_with(&format!("{}:", cap.id)),
                        format!("{file} line {}: ref {r} names another capture", i + 1),
                    )?;
                }
            }
        }
        ensure(good.id != pid.id, "captures share an ID")?;
        Ok(format!(
            "{}; every event's spans match its own capture's raw bytes ({} + {} events); exports tag every record with its own capture ID",
            shown.join("; "),
            good.events().len(),
            pid.events().len()
        ))
    }

    fn pid_foreign_ref(&mut self) -> Result<String, String> {
        let good = self.cap("good")?;
        let pid = self.cap("pidswap")?;
        let mut shown = Vec::new();
        for (a, b) in [(&pid, &good), (&good, &pid)] {
            let foreign = format!("{}:e1", b.id);
            let o = self.run_expect(
                argv![
                    "inspect",
                    &a.evidence,
                    "--event",
                    &foreign,
                    "--format",
                    "json"
                ],
                2,
            )?;
            ensure(
                o.error_class().as_deref() == Some("foreign_event_reference")
                    && o.stdout.is_empty(),
                format!(
                    "inspect {} --event {foreign}: class {:?}",
                    a.key,
                    o.error_class()
                ),
            )?;
            shown.push(format!(
                "{} --event {foreign}: exit 2 foreign_event_reference",
                a.key
            ));
        }
        Ok(shown.join("; "))
    }

    // ----------------------------------------------------------------- item 3

    fn item3(&mut self) {
        self.check(
            3,
            "M3-BASELINE-CREATE",
            "baseline create from the good evidence only: exit 0, mode 0600, one verified source with the good capture's digest",
            Ctx::baseline_create,
        );
        self.check(
            3,
            "M3-BASELINE-INSPECT",
            "baseline inspect (text and json): exit 0, content digest verified, source and behavior count match the baseline file",
            Ctx::baseline_inspect,
        );
        self.check(
            3,
            "M3-HARDENED-BASELINE",
            "baseline create from the hostile-text evidence writes a baseline without any raw dangerous character; the planted paths decode from it unchanged",
            Ctx::hardened_baseline,
        );
        self.check(
            3,
            "M3-COMPARE-CHANGED",
            "baseline compare of the changed run: exit 1, new execution of /usr/bin/logger and the configuration open changed from completed to failed ENOENT, cited at the labelled lines",
            Ctx::compare_changed,
        );
        self.check(
            3,
            "M3-COMPARE-RENUMBERED",
            "baseline compare of the renumbered variant (other PIDs, timestamps, descriptors): exit 0, zero deviations",
            Ctx::compare_renumbered,
        );
        self.check(
            3,
            "M3-DIFF-CHANGED",
            "diff good vs changed: exit 1, the logger execution is added and the configuration open is modified completed -> failed ENOENT",
            Ctx::diff_changed,
        );
        self.check(
            3,
            "M3-DIFF-RENUMBERED",
            "diff good vs renumbered: exit 0, nothing added, removed or modified",
            Ctx::diff_renumbered,
        );
    }

    fn baseline_create(&mut self) -> Result<String, String> {
        let good = self.cap("good")?;
        let o = self.run_expect(
            argv!["baseline", "create", "-o", "baseline.json", &good.evidence],
            0,
        )?;
        ensure(
            o.stdout.is_empty(),
            "baseline create wrote to standard output",
        )?;
        if let Some(m) = util::mode_of(&self.out.join("baseline.json")) {
            ensure(m == 0o600, format!("baseline mode is {m:o}, expected 600"))?;
        }
        let bytes = self.read_out("baseline.json")?;
        let v: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("baseline is not JSON: {e}"))?;
        self.register("baseline", "baseline.json", v.clone());
        ensure(
            s(&v, "/format") == Some("runfoil-baseline"),
            "not a runfoil-baseline document",
        )?;
        let sources = arr(&v, "/sources");
        ensure(
            sources.len() == 1,
            format!("{} sources, expected 1", sources.len()),
        )?;
        let src = &sources[0];
        let digest = sha256_hex(&good.bytes);
        ensure(
            s(src, "/capture_id") == Some(good.id.as_str())
                && s(src, "/evidence_sha256") == Some(digest.as_str())
                && s(src, "/manifest") == Some("verified"),
            "the source is not the verified good evidence",
        )?;
        let behaviors = arr(&v, "/behaviors").len();
        ensure(behaviors > 0, "baseline has no behaviors")?;
        Ok(format!(
            "exit 0; 1 source {} (evidence sha256 {}..., manifest verified); {behaviors} behaviors; content sha256 {}...",
            good.id,
            short(&digest),
            short(s(&v, "/content_sha256").unwrap_or(""))
        ))
    }

    fn hardened_baseline(&mut self) -> Result<String, String> {
        let cap = self.cap("hostile")?;
        let file = "baseline-hostile.json";
        self.run_expect(argv!["baseline", "create", "-o", file, &cap.evidence], 0)?;
        let bytes = self.read_out(file)?;
        let raw = raw_dangerous(&bytes)?;
        ensure(
            raw.is_empty(),
            format!(
                "{file} contains raw dangerous characters: {}",
                raw.join(", ")
            ),
        )?;
        let v: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("{file} is not JSON: {e}"))?;
        self.register("baseline", file, v.clone());
        let mut strings = Vec::new();
        json_strings(&v, &mut strings);
        let found = HOSTILE_PATHS
            .iter()
            .filter(|p| strings.iter().any(|x| x.contains(*p)))
            .count();
        ensure(
            found > 0,
            "no planted path decodes from the baseline; the check would prove nothing",
        )?;
        let o = self.run_expect(argv!["baseline", "inspect", file], 0)?;
        ensure(
            o.stdout_text().contains("verified"),
            "baseline inspect does not report a verified content digest",
        )?;
        Ok(format!(
            "{} bytes without raw dangerous characters; {found} of {} planted paths decode from it; baseline inspect verifies it",
            bytes.len(),
            HOSTILE_PATHS.len()
        ))
    }

    fn baseline_inspect(&mut self) -> Result<String, String> {
        let base: Value = serde_json::from_slice(&self.read_out("baseline.json")?)
            .map_err(|e| format!("baseline is not JSON: {e}"))?;
        let content = s(&base, "/content_sha256").unwrap_or("").to_string();
        let t = self.run_expect(argv!["baseline", "inspect", "baseline.json"], 0)?;
        ensure(
            t.stdout_text().contains(&content) && t.stdout_text().contains("verified"),
            "text output does not show the verified content digest",
        )?;
        self.save("baseline-inspect.txt", &t.stdout)?;
        let o = self.run_expect(
            argv!["baseline", "inspect", "baseline.json", "--format", "json"],
            0,
        )?;
        let v = self.json_of(&o, None, "baseline inspect")?;
        self.save("baseline-inspect.json", &o.stdout)?;
        ensure(
            s(&v, "/format") == Some("runfoil-baseline-inspection")
                && v.get("content_verified") == Some(&Value::Bool(true))
                && s(&v, "/content_sha256") == Some(content.as_str()),
            "inspection does not report the verified content digest",
        )?;
        ensure(
            u(&v, "/behavior_count") == Some(arr(&base, "/behaviors").len() as u64)
                && arr(&v, "/sources").len() == 1
                && s(&v, "/sources/0/capture_id") == s(&base, "/sources/0/capture_id"),
            "inspection disagrees with the baseline file",
        )?;
        let execs: Vec<String> = arr(&v, "/executions")
            .iter()
            .filter_map(|e| s(e, "/program").map(str::to_string))
            .collect();
        Ok(format!(
            "text exit 0, json exit 0: content {}... verified; {} behaviors; executions {execs:?}",
            short(&content),
            u(&v, "/behavior_count").unwrap_or(0)
        ))
    }

    fn compare_changed(&mut self) -> Result<String, String> {
        let changed = self.cap("changed")?;
        let labels = self.fixture_labels(CHANGED)?;
        let t = self.run_expect(
            argv!["baseline", "compare", "baseline.json", &changed.evidence],
            1,
        )?;
        self.save("baseline-compare-changed.txt", &t.stdout)?;
        let o = self.run_expect(
            argv![
                "baseline",
                "compare",
                "baseline.json",
                &changed.evidence,
                "--format",
                "json"
            ],
            1,
        )?;
        let v = self.json_of(&o, None, "baseline compare changed")?;
        self.save("baseline-compare-changed.json", &o.stdout)?;
        ensure(
            s(&v, "/observed/capture_id") == Some(changed.id.as_str()),
            "wrong observed capture",
        )?;
        let devs = arr(&v, "/deviations");
        let mut shown = Vec::new();
        for a in arr(&labels, "/expected_vs_good/added") {
            let kind = s(a, "/kind").unwrap_or("");
            let target = s(a, "/target").unwrap_or("");
            let category = if kind == "exec" {
                "new_execution"
            } else {
                "new_behavior"
            };
            let d = devs
                .iter()
                .find(|d| {
                    s(d, "/category") == Some(category)
                        && s(d, "/kind") == Some(kind)
                        && s(d, "/target") == Some(target)
                })
                .ok_or_else(|| format!("no {category} deviation for {kind} {target}"))?;
            let line = labelled_line(&labels, |o| {
                o.get("target").and_then(Value::as_str) == Some(target)
            })
            .ok_or_else(|| format!("no labelled line for {target}"))?;
            let refs = variant_refs(d, "/observed", Some("completed"), None)?;
            let at = refs_at_line(&changed, &refs, line)?;
            shown.push(format!("{category} {kind} {target} [{at}]"));
        }
        for m in arr(&labels, "/expected_vs_good/modified") {
            let target = s(m, "/target").unwrap_or("");
            let d = devs
                .iter()
                .find(|d| {
                    s(d, "/category") == Some("outcome_changed") && s(d, "/target") == Some(target)
                })
                .ok_or_else(|| format!("no outcome_changed deviation for {target}"))?;
            let from = s(m, "/from").unwrap_or("");
            ensure(
                arr(d, "/baseline")
                    .iter()
                    .any(|b| s(b, "/outcome") == Some(from)),
                format!("baseline side of {target} does not record {from}"),
            )?;
            let refs = variant_refs(d, "/observed", s(m, "/to"), s(m, "/errno"))?;
            let line = labelled_line(&labels, |o| {
                o.get("target").and_then(Value::as_str) == Some(target)
                    && o.get("outcome").and_then(Value::as_str) == s(m, "/to")
            })
            .ok_or_else(|| format!("no labelled line for {target}"))?;
            let at = refs_at_line(&changed, &refs, line)?;
            shown.push(format!(
                "outcome_changed {target} {from} -> {} {} [{at}]",
                s(m, "/to").unwrap_or(""),
                s(m, "/errno").unwrap_or("")
            ));
        }
        ensure(
            !shown.is_empty(),
            "labels.json lists no expected deviations",
        )?;
        Ok(format!(
            "exit 1 (text and json); {} deviations; {}",
            devs.len(),
            shown.join("; ")
        ))
    }

    fn compare_renumbered(&mut self) -> Result<String, String> {
        let good = self.cap("good")?;
        let ren = self.cap("renumbered")?;
        let t = self.run_expect(
            argv!["baseline", "compare", "baseline.json", &ren.evidence],
            0,
        )?;
        self.save("baseline-compare-renumbered.txt", &t.stdout)?;
        let o = self.run_expect(
            argv![
                "baseline",
                "compare",
                "baseline.json",
                &ren.evidence,
                "--format",
                "json"
            ],
            0,
        )?;
        let v = self.json_of(&o, None, "baseline compare renumbered")?;
        self.save("baseline-compare-renumbered.json", &o.stdout)?;
        ensure(
            arr(&v, "/deviations").is_empty() && u(&v, "/summary/deviations") == Some(0),
            format!("{} deviations reported", arr(&v, "/deviations").len()),
        )?;
        let gp = lines::tasks_in_order(&good.raw);
        let rp = lines::tasks_in_order(&ren.raw);
        ensure(
            gp != rp,
            "the renumbered fixture uses the same PIDs; it would not test anything",
        )?;
        let fds_differ = good.raw != ren.raw;
        Ok(format!(
            "exit 0 (text and json); 0 deviations; PIDs {rp:?} vs {gp:?}, inputs differ: {fds_differ}; captures {} vs {}",
            ren.id, good.id
        ))
    }

    fn diff_changed(&mut self) -> Result<String, String> {
        let good = self.cap("good")?;
        let changed = self.cap("changed")?;
        let labels = self.fixture_labels(CHANGED)?;
        let t = self.run_expect(argv!["diff", &good.evidence, &changed.evidence], 1)?;
        self.save("diff-good-changed.txt", &t.stdout)?;
        let o = self.run_expect(
            argv![
                "diff",
                &good.evidence,
                &changed.evidence,
                "--format",
                "json"
            ],
            1,
        )?;
        let v = self.json_of(&o, Some("diff"), "diff good changed")?;
        self.save("diff-good-changed.json", &o.stdout)?;
        let mut shown = Vec::new();
        for a in arr(&labels, "/expected_vs_good/added") {
            let target = s(a, "/target").unwrap_or("");
            let e = arr(&v, "/added")
                .iter()
                .find(|e| s(e, "/kind") == s(a, "/kind") && s(e, "/target") == Some(target))
                .ok_or_else(|| format!("{target} is not in added"))?;
            let refs = variant_refs(e, "/right", Some("completed"), None)?;
            let line = labelled_line(&labels, |o| {
                o.get("target").and_then(Value::as_str) == Some(target)
            })
            .ok_or("no labelled line")?;
            shown.push(format!(
                "+ {target} [{}]",
                refs_at_line(&changed, &refs, line)?
            ));
        }
        for m in arr(&labels, "/expected_vs_good/modified") {
            let target = s(m, "/target").unwrap_or("");
            let e = arr(&v, "/modified")
                .iter()
                .find(|e| s(e, "/target") == Some(target))
                .ok_or_else(|| format!("{target} is not in modified"))?;
            let left = variant_refs(e, "/left", s(m, "/from"), None)?;
            let right = variant_refs(e, "/right", s(m, "/to"), s(m, "/errno"))?;
            for r in &left {
                good.resolve_qref(r)?;
            }
            for r in &right {
                changed.resolve_qref(r)?;
            }
            shown.push(format!(
                "~ {target} {} {left:?} -> {} {} {right:?}",
                s(m, "/from").unwrap_or(""),
                s(m, "/to").unwrap_or(""),
                s(m, "/errno").unwrap_or("")
            ));
        }
        Ok(format!(
            "exit 1 (text and json); added {}, removed {}, modified {}; {}",
            u(&v, "/summary/added").unwrap_or(0),
            u(&v, "/summary/removed").unwrap_or(0),
            u(&v, "/summary/modified").unwrap_or(0),
            shown.join("; ")
        ))
    }

    fn diff_renumbered(&mut self) -> Result<String, String> {
        let good = self.cap("good")?;
        let ren = self.cap("renumbered")?;
        let o = self.run_expect(
            argv!["diff", &good.evidence, &ren.evidence, "--format", "json"],
            0,
        )?;
        let v = self.json_of(&o, Some("diff"), "diff good renumbered")?;
        self.save("diff-good-renumbered.json", &o.stdout)?;
        for k in ["added", "removed", "modified"] {
            ensure(
                arr(&v, &format!("/{k}")).is_empty(),
                format!("{k} is not empty"),
            )?;
        }
        Ok(format!(
            "exit 0; added 0, removed 0, modified 0, unchanged {}",
            u(&v, "/summary/unchanged").unwrap_or(0)
        ))
    }

    // ----------------------------------------------------------------- item 4

    fn item4(&mut self) {
        self.check(
            4,
            "M4-DIAGNOSE-CHANGED",
            "diagnose changed: the top finding diagnoses the missing configuration (failed ENOENT) with its confidence and an allowed root-cause confidence; every supporting ID resolves",
            Ctx::diagnose_changed,
        );
        self.check(
            4,
            "M4-REPORT-MARKDOWN",
            "report --format markdown -o FILE: errno, outcome, confidence and root-cause confidence present; every cited reference resolves at the stated line",
            Ctx::report_markdown,
        );
        self.check(
            4,
            "M4-REPORT-JSON",
            "report --format json (with and without --baseline): top finding fields and every evidence reference resolved with the evidence's spans",
            Ctx::report_json,
        );
        self.check(
            4,
            "M4-REPORT-FORMATS",
            "report text, HTML, Markdown and JSON for both runs: exit 0, HTML has no script, standard output identical to -o",
            Ctx::report_formats,
        );
        self.check(
            4,
            "M4-NEGATIVE-CONTROL",
            "diagnose good: no diagnosis and no root cause; the failed optional probe of the local override file is only an observation",
            Ctx::negative_control,
        );
        self.check(
            4,
            "M4-RENAMED",
            "a variant of the changed fixture with every 'notewell' renamed is diagnosed at the renamed path (nothing hard-coded to the fixture name)",
            Ctx::renamed_variant,
        );
        self.check(
            4,
            "M4-RULES-CATALOG",
            "every finding's rule ID and version is listed by runfoil rules --format json",
            Ctx::rules_catalog,
        );
    }

    fn diagnose_changed(&mut self) -> Result<String, String> {
        let cap = self.cap("changed")?;
        let labels = self.fixture_labels(CHANGED)?;
        let want = labels
            .get("expected_diagnosis")
            .cloned()
            .ok_or("labels.json has no expected_diagnosis")?;
        let d = self.diagnose("changed")?;
        let t = self.run_expect(argv!["diagnose", &cap.evidence], 0)?;
        self.save("diagnosis-changed.txt", &t.stdout)?;
        let findings = arr(&d, "/findings");
        let top = findings.first().ok_or("no findings")?;
        let field = |p: &str| s(top, p).unwrap_or("");
        let allowed: Vec<&str> = arr(&want, "/root_cause_confidence_one_of")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let mut bad = Vec::new();
        for (name, got, exp) in [
            ("kind", field("/kind"), "diagnosis"),
            (
                "target",
                field("/target"),
                s(&want, "/target").unwrap_or("?"),
            ),
            ("errno", field("/errno"), s(&want, "/errno").unwrap_or("?")),
            (
                "outcome",
                field("/outcome"),
                s(&want, "/outcome").unwrap_or("?"),
            ),
            (
                "confidence",
                field("/confidence"),
                s(&want, "/observation_confidence").unwrap_or("?"),
            ),
        ] {
            if got != exp {
                bad.push(format!("{name} {got:?}, expected {exp:?}"));
            }
        }
        let rc = field("/root_cause/confidence");
        if !allowed.contains(&rc) {
            bad.push(format!("root cause confidence {rc:?}, allowed {allowed:?}"));
        }
        if field("/root_cause/statement").is_empty() {
            bad.push("root cause has no statement".into());
        }
        if u(top, "/rank") != Some(1) {
            bad.push("top finding is not rank 1".into());
        }
        let with_rc = findings
            .iter()
            .filter(|f| f.get("root_cause").is_some_and(|r| !r.is_null()))
            .count();
        if with_rc != 1 {
            bad.push(format!(
                "{with_rc} findings carry a root cause, expected exactly 1"
            ));
        }
        ensure(bad.is_empty(), bad.join("; "))?;
        // Every supporting and symptom event resolves; the anchor is the labelled failed open.
        let mut cited: Vec<String> = Vec::new();
        for e in arr(top, "/supporting_events").iter().chain(
            arr(top, "/symptoms")
                .iter()
                .flat_map(|sym| arr(sym, "/events").iter()),
        ) {
            let id = e.as_str().unwrap_or_default();
            let (_, lines) = cap.resolve_local(id)?;
            let shown = format!("{id}@{lines:?}");
            if !cited.contains(&shown) {
                cited.push(shown);
            }
        }
        let anchor_line = labelled_line(&labels, |o| {
            o.get("target").and_then(Value::as_str) == s(&want, "/target")
                && o.get("outcome").and_then(Value::as_str) == s(&want, "/outcome")
        })
        .ok_or("no labelled line for the expected diagnosis target")?;
        let anchor = arr(top, "/supporting_events")
            .first()
            .and_then(Value::as_str)
            .unwrap_or("");
        let (_, anchor_lines) = cap.resolve_local(anchor)?;
        ensure(
            anchor_lines == [anchor_line],
            format!("anchor {anchor} is on {anchor_lines:?}, labelled line {anchor_line}"),
        )?;
        Ok(format!(
            "{} rank 1: diagnosis {} failed {} confidence {}, root cause {rc}; cited {}; {} findings, 1 with a root cause",
            field("/id"),
            field("/target"),
            field("/errno"),
            field("/confidence"),
            cited.join(", "),
            findings.len()
        ))
    }

    fn report_markdown(&mut self) -> Result<String, String> {
        let cap = self.cap("changed")?;
        let d = self.diagnose("changed")?;
        let o = self.run_expect(
            argv![
                "report",
                &cap.evidence,
                "--format",
                "markdown",
                "-o",
                "report-changed.md"
            ],
            0,
        )?;
        ensure(o.stdout.is_empty(), "report -o wrote to standard output")?;
        if let Some(m) = util::mode_of(&self.out.join("report-changed.md")) {
            ensure(m == 0o600, format!("report mode is {m:o}, expected 600"))?;
        }
        let md = String::from_utf8_lossy(&self.read_out("report-changed.md")?).into_owned();
        let top = arr(&d, "/findings").first().cloned().ok_or("no findings")?;
        let fid = s(&top, "/id").unwrap_or("");
        let start = md
            .find(fid)
            .ok_or_else(|| format!("finding {fid} is not in the report"))?;
        let block_end = md[start..].find("\n### ").map_or(md.len(), |i| start + i);
        let block = md_unescape(&md[start..block_end]);
        let mut missing = Vec::new();
        for (what, value) in [
            ("errno", s(&top, "/errno").unwrap_or("?")),
            ("outcome", s(&top, "/outcome").unwrap_or("?")),
            ("confidence", s(&top, "/confidence").unwrap_or("?")),
            (
                "root cause confidence",
                s(&top, "/root_cause/confidence").unwrap_or("?"),
            ),
            ("target", s(&top, "/target").unwrap_or("?")),
        ] {
            if !block.contains(value) {
                missing.push(format!("{what} {value:?}"));
            }
        }
        ensure(
            missing.is_empty(),
            format!("finding section lacks {}", missing.join(", ")),
        )?;
        let refs = find_qrefs(&md);
        let mut cited: BTreeSet<String> = BTreeSet::new();
        for r in &refs {
            let q = format!("{}:{}", r.capture_id, r.event_id);
            let (_, lines) = cap.resolve_qref(&q)?;
            if let Some(l) = r.line {
                ensure(
                    lines.first() == Some(&l),
                    format!("{q} annotated line {l}, event spans {lines:?}"),
                )?;
            }
            cited.insert(r.event_id.clone());
        }
        for e in arr(&top, "/supporting_events") {
            let id = e.as_str().unwrap_or("");
            ensure(
                cited.contains(id),
                format!("supporting event {id} is not cited in the report"),
            )?;
        }
        let annotated = refs.iter().filter(|r| r.line.is_some()).count();
        Ok(format!(
            "exit 0, stdout empty, mode 0600; {fid} section has errno {}, outcome {}, confidence {}, root cause ({}); {} qualified refs ({annotated} with line numbers) all {} and resolvable",
            s(&top, "/errno").unwrap_or(""),
            s(&top, "/outcome").unwrap_or(""),
            s(&top, "/confidence").unwrap_or(""),
            s(&top, "/root_cause/confidence").unwrap_or(""),
            refs.len(),
            cap.id
        ))
    }

    fn report_json(&mut self) -> Result<String, String> {
        let cap = self.cap("changed")?;
        let d = self.diagnose("changed")?;
        let mut shown = Vec::new();
        let base_ok = self.out.join("baseline.json").is_file();
        let mut variants: Vec<(&str, Vec<std::ffi::OsString>)> = vec![(
            "report-changed.json",
            argv![
                "report",
                &cap.evidence,
                "--format",
                "json",
                "-o",
                "report-changed.json"
            ],
        )];
        if base_ok {
            variants.push((
                "report-changed-baseline.json",
                argv![
                    "report",
                    &cap.evidence,
                    "--format",
                    "json",
                    "--baseline",
                    "baseline.json",
                    "-o",
                    "report-changed-baseline.json"
                ],
            ));
        }
        for (file, args) in variants {
            self.run_expect(args, 0)?;
            let v: Value = serde_json::from_slice(&self.read_out(file)?)
                .map_err(|e| format!("{file} is not JSON: {e}"))?;
            self.register("report", file, v.clone());
            ensure(
                s(&v, "/verification/status") == Some("verified"),
                format!("{file}: not verified"),
            )?;
            let top = arr(&v, "/findings/items")
                .first()
                .ok_or("no findings in the report")?;
            let dt = arr(&d, "/findings")
                .first()
                .ok_or("no findings in the diagnosis")?;
            for p in [
                "/id",
                "/errno",
                "/outcome",
                "/confidence",
                "/root_cause/confidence",
                "/target",
            ] {
                ensure(
                    s(top, p) == s(dt, p),
                    format!("{file}: {p} differs from the diagnosis"),
                )?;
            }
            let mut n = 0;
            let mut bad = Vec::new();
            walk_refs(&v, &mut |r| {
                n += 1;
                let q = s(r, "/ref").unwrap_or("");
                match cap.resolve_qref(q) {
                    Ok((ev, _)) => {
                        if r.get("resolved") != Some(&Value::Bool(true))
                            || r.get("source") != ev.get("source")
                        {
                            bad.push(format!(
                                "{q}: resolved flag or spans differ from the evidence"
                            ));
                        }
                    }
                    Err(e) => bad.push(e),
                }
            });
            ensure(bad.is_empty(), format!("{file}: {}", bad.join("; ")))?;
            ensure(n > 0, format!("{file}: no evidence references"))?;
            if file.contains("baseline") {
                ensure(
                    v.get("baseline").is_some_and(|b| !b.is_null()),
                    "baseline section missing",
                )?;
            }
            shown.push(format!("{file}: {n} refs resolved"));
        }
        ensure(
            base_ok,
            "no baseline for the --baseline variant (see M3-BASELINE-CREATE)",
        )?;
        Ok(shown.join("; "))
    }

    fn report_formats(&mut self) -> Result<String, String> {
        let mut shown = Vec::new();
        for key in ["good", "changed"] {
            let cap = self.cap(key)?;
            for (fmt, ext) in [
                ("text", "txt"),
                ("html", "html"),
                ("markdown", "md"),
                ("json", "json"),
            ] {
                let file = format!("report-{key}-all.{ext}");
                let o = self.run_expect(
                    argv!["report", &cap.evidence, "--format", fmt, "-o", &file],
                    0,
                )?;
                ensure(o.stdout.is_empty(), "report -o wrote to standard output")?;
                let bytes = self.read_out(&file)?;
                ensure(!bytes.is_empty(), format!("{file} is empty"))?;
                if fmt == "html" {
                    let lower = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
                    ensure(
                        !lower.contains("<script"),
                        format!("{file} contains a script element"),
                    )?;
                }
                if fmt == "json" {
                    let v: Value =
                        serde_json::from_slice(&bytes).map_err(|e| format!("{file}: {e}"))?;
                    self.register("report", &file, v);
                }
            }
            // Standard output and -o are byte-identical.
            let o = self.run_expect(argv!["report", &cap.evidence, "--format", "markdown"], 0)?;
            ensure(
                o.stdout == self.read_out(&format!("report-{key}-all.md"))?,
                format!("{key}: report on stdout differs from report -o"),
            )?;
            shown.push(format!("{key}: text, html, markdown, json written"));
        }
        Ok(format!(
            "{}; HTML without script; stdout identical to -o",
            shown.join("; ")
        ))
    }

    fn negative_control(&mut self) -> Result<String, String> {
        let cap = self.cap("good")?;
        let labels = self.fixture_labels(GOOD)?;
        let d = self.diagnose("good")?;
        let t = self.run_expect(argv!["diagnose", &cap.evidence], 0)?;
        self.save("diagnosis-good.txt", &t.stdout)?;
        let findings = arr(&d, "/findings");
        let diagnoses = findings
            .iter()
            .filter(|f| s(f, "/kind") == Some("diagnosis"))
            .count();
        let root_causes = findings
            .iter()
            .filter(|f| f.get("root_cause").is_some_and(|r| !r.is_null()))
            .count();
        ensure(
            diagnoses == 0,
            format!("{diagnoses} findings of kind diagnosis"),
        )?;
        ensure(
            root_causes == 0,
            format!("{root_causes} findings with a root cause"),
        )?;
        let probes: Vec<&Value> = arr(&labels, "/observations")
            .iter()
            .filter(|o| o.get("outcome").and_then(Value::as_str) == Some("failed"))
            .collect();
        ensure(
            !probes.is_empty(),
            "labels.json has no failed observation in the good run",
        )?;
        let mut shown = Vec::new();
        for p in probes {
            let line = p
                .get("line")
                .and_then(Value::as_u64)
                .ok_or("probe label has no line")?;
            let target = p.get("target").and_then(Value::as_str).unwrap_or("");
            let evs = cap.events_on_line(line);
            let ev_id = evs
                .first()
                .and_then(|e| s(e, "/id"))
                .ok_or("no event on the probe line")?;
            let f = findings
                .iter()
                .find(|f| {
                    arr(f, "/supporting_events")
                        .iter()
                        .any(|e| e.as_str() == Some(ev_id))
                })
                .ok_or_else(|| format!("no finding cites the probe {ev_id}"))?;
            ensure(
                s(f, "/kind") == Some("observation")
                    && f.get("root_cause").is_some_and(Value::is_null)
                    && s(f, "/target") == Some(target)
                    && s(f, "/errno") == p.get("errno").and_then(Value::as_str),
                format!("the finding for {target} is not a plain observation"),
            )?;
            shown.push(format!(
                "{} observation {target} {} severity {} confidence {}, no root cause",
                s(f, "/id").unwrap_or(""),
                s(f, "/errno").unwrap_or(""),
                s(f, "/severity").unwrap_or(""),
                s(f, "/confidence").unwrap_or("")
            ));
        }
        let severities: Vec<&str> = findings.iter().filter_map(|f| s(f, "/severity")).collect();
        Ok(format!(
            "{} findings, 0 diagnoses, 0 root causes (severities {severities:?}); {}",
            findings.len(),
            shown.join("; ")
        ))
    }

    fn renamed_variant(&mut self) -> Result<String, String> {
        let changed = self.cap("changed")?;
        let labels = self.fixture_labels(CHANGED)?;
        let text = String::from_utf8(changed.raw.clone())
            .map_err(|_| "fixture is not UTF-8".to_string())?;
        let occurrences = text.matches(PRODUCT).count();
        ensure(
            occurrences > 0,
            "the changed fixture does not mention the product name",
        )?;
        let renamed = text.replace(PRODUCT, RENAMED_PRODUCT);
        let path = self.inputs.join(CHANGED.replace(PRODUCT, RENAMED_PRODUCT));
        write_private(&path, renamed.as_bytes())
            .map_err(|e| format!("cannot write variant: {e}"))?;
        self.import("renamed", &path, "renamed.json")?;
        let cap = self.cap("renamed")?;
        ensure(
            !String::from_utf8_lossy(&cap.bytes).contains(PRODUCT),
            "the renamed evidence still contains the original name",
        )?;
        let o = self.run_expect(argv!["diagnose", &cap.evidence, "--format", "json"], 0)?;
        let d = self.json_of(&o, Some("diagnosis"), "diagnose renamed")?;
        self.save("diagnosis-renamed.json", &o.stdout)?;
        self.diag.insert("renamed".into(), d.clone());
        ensure(
            !o.stdout_text().contains(PRODUCT),
            "the diagnosis mentions the original name",
        )?;
        let want_target = s(&labels, "/expected_diagnosis/target")
            .ok_or("no expected diagnosis target")?
            .replace(PRODUCT, RENAMED_PRODUCT);
        let top = arr(&d, "/findings").first().ok_or("no findings")?;
        ensure(
            s(top, "/kind") == Some("diagnosis")
                && s(top, "/target") == Some(want_target.as_str())
                && s(top, "/errno") == s(&labels, "/expected_diagnosis/errno")
                && s(top, "/outcome") == s(&labels, "/expected_diagnosis/outcome")
                && top.get("root_cause").is_some_and(|r| !r.is_null()),
            format!(
                "top finding is {:?} {:?} {:?}, expected a diagnosis of {want_target}",
                s(top, "/kind"),
                s(top, "/target"),
                s(top, "/errno")
            ),
        )?;
        for e in arr(top, "/supporting_events") {
            cap.resolve_local(e.as_str().unwrap_or_default())?;
        }
        Ok(format!(
            "{occurrences} occurrences renamed; {}; top finding {} diagnosis {want_target} {} root cause {}; no '{PRODUCT}' in evidence or diagnosis",
            cap.id,
            s(top, "/id").unwrap_or(""),
            s(top, "/errno").unwrap_or(""),
            s(top, "/root_cause/confidence").unwrap_or("")
        ))
    }

    fn rules_catalog(&mut self) -> Result<String, String> {
        let o = self.run_expect(argv!["rules", "--format", "json"], 0)?;
        let v = self.json_of(&o, Some("rules"), "rules")?;
        self.save("rules.json", &o.stdout)?;
        let t = self.run_expect(argv!["rules"], 0)?;
        self.save("rules.txt", &t.stdout)?;
        let catalog: BTreeMap<String, u64> = arr(&v, "/rules")
            .iter()
            .filter_map(|r| Some((s(r, "/id")?.to_string(), u(r, "/version")?)))
            .collect();
        ensure(!catalog.is_empty(), "the rule catalog is empty")?;
        let mut used = BTreeSet::new();
        let diags: Vec<(String, Value)> = self
            .diag
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        ensure(!diags.is_empty(), "no diagnosis was produced")?;
        for (key, d) in &diags {
            for f in arr(d, "/findings") {
                let rid = s(f, "/rule_id").unwrap_or("");
                let ver = u(f, "/rule_version");
                ensure(
                    catalog.get(rid).copied() == ver,
                    format!("{key}: finding rule {rid} version {ver:?} is not in the catalog"),
                )?;
                ensure(
                    s(f, "/id").is_some_and(|id| id.starts_with(&format!("{rid}@"))),
                    format!("{key}: finding ID does not start with its rule ID"),
                )?;
                used.insert(rid.to_string());
            }
        }
        Ok(format!(
            "{} rules in the catalog (ruleset {}); findings of {} diagnoses use {used:?}, all listed with matching versions",
            catalog.len(),
            s(&v, "/ruleset_version").unwrap_or("?"),
            diags.len()
        ))
    }

    // ----------------------------------------------------------------- item 5

    fn item5(&mut self) {
        self.check(
            5,
            "M5-EXPORT-RECORDS",
            "export -o FILE: every line parses; order header, process*, event*, finding*, accounting, trailer; IDs equal the evidence's; trailer counts match",
            Ctx::export_records,
        );
        self.check(
            5,
            "M5-EXPORT-DETERMINISTIC",
            "two exports of the same evidence, and export to standard output, are byte-identical",
            Ctx::export_deterministic,
        );
        self.check(
            5,
            "M5-EXPORT-PRIVACY",
            "export privacy: payloads and environment values redacted, secret-line events carry no secret, no raw trace line is reproduced",
            Ctx::export_privacy,
        );
        self.check(
            5,
            "M5-GRAPH-EDGE",
            "graph --format json links the root process to the /usr/bin/gzip executable (spawn and exec edges) and the cited events resolve to the labelled lines",
            Ctx::graph_edge,
        );
        self.check(
            5,
            "M5-FINGERPRINT-EQUAL",
            "fingerprint good --compare renumbered: exit 0, equal (also against a saved fingerprint document)",
            Ctx::fingerprint_equal,
        );
        self.check(
            5,
            "M5-FINGERPRINT-DIFFERENT",
            "fingerprint good --compare changed: exit 1, different",
            Ctx::fingerprint_different,
        );
    }

    fn export_records(&mut self) -> Result<String, String> {
        let mut shown = Vec::new();
        for key in ["good", "changed"] {
            let cap = self.cap(key)?;
            let d = self.diagnose(key)?;
            let file = format!("export-{key}.jsonl");
            let o = self.run_expect(argv!["export", &cap.evidence, "-o", &file], 0)?;
            ensure(o.stdout.is_empty(), "export -o wrote to standard output")?;
            if let Some(m) = util::mode_of(&self.out.join(&file)) {
                ensure(m == 0o600, format!("{file} mode is {m:o}, expected 600"))?;
            }
            let bytes = self.read_out(&file)?;
            ensure(
                bytes.ends_with(b"\n"),
                format!("{file} does not end with a newline"),
            )?;
            let text = String::from_utf8(bytes).map_err(|_| format!("{file} is not UTF-8"))?;
            let rank = |r: &str| match r {
                "header" => Some(0),
                "process" => Some(1),
                "event" => Some(2),
                "finding" => Some(3),
                "accounting" => Some(4),
                "trailer" => Some(5),
                _ => None,
            };
            let mut last = 0;
            let mut counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut procs = Vec::new();
            let mut events = Vec::new();
            let mut finds = Vec::new();
            let mut header = Value::Null;
            let mut trailer = Value::Null;
            let lines: Vec<&str> = text.split_terminator('\n').collect();
            for (i, line) in lines.iter().enumerate() {
                let n = i + 1;
                ensure(
                    line.starts_with("{\"schema\":\"runfoil-export/1\",\"record\":\""),
                    format!("{file} line {n} does not start with the record prefix"),
                )?;
                let v: Value =
                    serde_json::from_str(line).map_err(|e| format!("{file} line {n}: {e}"))?;
                self.register("export", &format!("{file}:{n}"), v.clone());
                let rec = s(&v, "/record").unwrap_or("").to_string();
                let r =
                    rank(&rec).ok_or_else(|| format!("{file} line {n}: unknown record {rec}"))?;
                ensure(r >= last, format!("{file} line {n}: {rec} out of order"))?;
                last = r;
                ensure(
                    s(&v, "/capture_id") == Some(cap.id.as_str()),
                    format!("{file} line {n}: wrong capture"),
                )?;
                *counts.entry(rec.clone()).or_default() += 1;
                match rec.as_str() {
                    "header" => header = v,
                    "trailer" => trailer = v,
                    "process" => {
                        let pid = s(&v, "/process_id").unwrap_or("").to_string();
                        ensure(
                            s(&v, "/ref") == Some(format!("{}:{pid}", cap.id).as_str()),
                            format!("{file} line {n}: process ref"),
                        )?;
                        procs.push(pid);
                    }
                    "event" => {
                        let eid = s(&v, "/event_id").unwrap_or("").to_string();
                        ensure(
                            s(&v, "/ref") == Some(format!("{}:{eid}", cap.id).as_str()),
                            format!("{file} line {n}: event ref"),
                        )?;
                        let ev = cap
                            .event(&eid)
                            .ok_or_else(|| format!("{file}: {eid} not in evidence"))?;
                        ensure(
                            v.get("source") == ev.get("source"),
                            format!("{file}: {eid} spans differ"),
                        )?;
                        events.push(eid);
                    }
                    "finding" => {
                        for e in arr(&v, "/supporting_events") {
                            cap.resolve_qref(e.as_str().unwrap_or(""))?;
                        }
                        finds.push(s(&v, "/finding_id").unwrap_or("").to_string());
                    }
                    _ => {}
                }
            }
            ensure(
                counts.get("header") == Some(&1)
                    && counts.get("accounting") == Some(&1)
                    && counts.get("trailer") == Some(&1),
                format!("{file}: header/accounting/trailer counts {counts:?}"),
            )?;
            ensure(
                lines
                    .first()
                    .is_some_and(|l| l.contains("\"record\":\"header\""))
                    && lines
                        .last()
                        .is_some_and(|l| l.contains("\"record\":\"trailer\"")),
                format!("{file}: header is not first or trailer is not last"),
            )?;
            let ev_ids: Vec<String> = cap
                .events()
                .iter()
                .filter_map(|e| s(e, "/id").map(str::to_string))
                .collect();
            let pr_ids: Vec<String> = cap
                .processes()
                .iter()
                .filter_map(|p| s(p, "/id").map(str::to_string))
                .collect();
            let fi_ids: Vec<String> = arr(&d, "/findings")
                .iter()
                .filter_map(|f| s(f, "/id").map(str::to_string))
                .collect();
            ensure(
                events == ev_ids,
                format!("{file}: event IDs differ from the evidence"),
            )?;
            ensure(
                procs == pr_ids,
                format!("{file}: process IDs differ from the evidence"),
            )?;
            ensure(
                finds == fi_ids,
                format!("{file}: finding IDs differ from the diagnosis"),
            )?;
            for (k, n) in &counts {
                if k != "trailer" {
                    ensure(
                        u(&trailer, &format!("/counts/{k}")) == Some(*n),
                        format!("{file}: trailer count {k}"),
                    )?;
                }
            }
            ensure(
                u(&trailer, "/records_total") == Some(lines.len() as u64)
                    && u(&header, "/event_count") == Some(events.len() as u64)
                    && u(&header, "/process_count") == Some(procs.len() as u64),
                format!("{file}: header or trailer totals disagree with the records"),
            )?;
            shown.push(format!(
                "{key}: {} records (1 header, {} process, {} event, {} finding, 1 accounting, 1 trailer)",
                lines.len(),
                procs.len(),
                events.len(),
                finds.len()
            ));
        }
        Ok(shown.join("; "))
    }

    fn export_deterministic(&mut self) -> Result<String, String> {
        let mut shown = Vec::new();
        for key in ["good", "changed"] {
            let cap = self.cap(key)?;
            let first = self.read_out(&format!("export-{key}.jsonl"))?;
            let file2 = format!("export-{key}-2.jsonl");
            self.run_expect(argv!["export", &cap.evidence, "-o", &file2], 0)?;
            let second = self.read_out(&file2)?;
            let o = self.run_expect(argv!["export", &cap.evidence], 0)?;
            ensure(first == second, format!("{key}: two exports differ"))?;
            ensure(
                o.stdout == first,
                format!("{key}: export to stdout differs from -o"),
            )?;
            shown.push(format!(
                "{key}: sha256 {}... x3",
                short(&sha256_hex(&first))
            ));
        }
        Ok(shown.join("; "))
    }

    fn export_privacy(&mut self) -> Result<String, String> {
        let needles = self.secret_needles()?;
        let mut shown = Vec::new();
        for (key, fixture) in [("good", GOOD), ("changed", CHANGED)] {
            let cap = self.cap(key)?;
            let labels = self.fixture_labels(fixture)?;
            let text = String::from_utf8_lossy(&self.read_out(&format!("export-{key}.jsonl"))?)
                .into_owned();
            let records: Vec<Value> = text
                .lines()
                .map(serde_json::from_str)
                .collect::<Result<_, _>>()
                .map_err(|e| format!("export-{key}.jsonl: {e}"))?;
            let header = records.first().ok_or("empty export")?;
            ensure(
                header.pointer("/redaction/payloads") == Some(&Value::Bool(true))
                    && header.pointer("/redaction/env_values") == Some(&Value::Bool(true)),
                format!("{key}: header does not record payload and environment redaction"),
            )?;
            let events: Vec<&Value> = records
                .iter()
                .filter(|r| s(r, "/record") == Some("event"))
                .collect();
            let secret_lines: Vec<u64> = arr(&labels, "/secret_lines")
                .iter()
                .filter_map(Value::as_u64)
                .collect();
            for line in &secret_lines {
                let recs: Vec<&&Value> = events
                    .iter()
                    .filter(|e| {
                        arr(e, "/source")
                            .iter()
                            .any(|sp| u(sp, "/line") == Some(*line))
                    })
                    .collect();
                ensure(
                    !recs.is_empty(),
                    format!("{key}: no event record for secret line {line}"),
                )?;
                for r in recs {
                    let ser = r.to_string();
                    ensure(
                        r.get("redacted") == Some(&Value::Bool(true)),
                        format!("{key}: event on secret line {line} is not marked redacted"),
                    )?;
                    ensure(
                        !needles.iter().any(|n| {
                            ser.as_bytes()
                                .windows(n.bytes.len())
                                .any(|w| w == n.bytes.as_slice())
                        }),
                        format!(
                            "{key}: event on secret line {line} contains a secret ({})",
                            s(r, "/event_id").unwrap_or("")
                        ),
                    )?;
                }
            }
            // Every completed data-transfer call with a printed buffer has its payload
            // replaced by a redaction marker.
            let mut payloads = 0;
            for e in &events {
                let name = s(e, "/name").unwrap_or("");
                if !matches!(
                    name,
                    "read" | "write" | "sendto" | "recvfrom" | "pread64" | "pwrite64"
                ) {
                    continue;
                }
                let has_str_buffer = arr(e, "/args")
                    .get(1)
                    .is_some_and(|a| s(a, "/t") == Some("str") || s(a, "/t") == Some("bytes"));
                ensure(
                    !has_str_buffer,
                    format!(
                        "{key}: {} ({name}) stores its buffer contents",
                        s(e, "/event_id").unwrap_or("")
                    ),
                )?;
                if arr(e, "/args").get(1).is_some_and(|a| {
                    s(a, "/t") == Some("redacted") && s(a, "/reason") == Some("payload")
                }) {
                    payloads += 1;
                }
            }
            ensure(payloads > 0, format!("{key}: no redacted payload found"))?;
            let raw_hits = cap
                .lines
                .iter()
                .filter(|l| l.end - l.start >= 24)
                .filter(|l| {
                    text.as_bytes()
                        .windows(l.end - l.start)
                        .any(|w| w == &cap.raw[l.start..l.end])
                })
                .count();
            ensure(
                raw_hits == 0,
                format!("{key}: {raw_hits} raw trace lines reproduced in the export"),
            )?;
            shown.push(format!(
                "{key}: redaction payloads+env_values; {} secret-line events redacted and clean; {payloads} payload buffers redacted; 0 raw lines",
                secret_lines.len()
            ));
        }
        Ok(shown.join("; "))
    }

    fn graph_edge(&mut self) -> Result<String, String> {
        let cap = self.cap("good")?;
        let labels = self.fixture_labels(GOOD)?;
        let o = self.run_expect(
            argv![
                "graph",
                &cap.evidence,
                "--format",
                "json",
                "-o",
                "graph-good.json"
            ],
            0,
        )?;
        ensure(o.stdout.is_empty(), "graph -o wrote to standard output")?;
        let v: Value = serde_json::from_slice(&self.read_out("graph-good.json")?)
            .map_err(|e| format!("graph is not JSON: {e}"))?;
        self.register("graph", "graph-good.json", v.clone());
        let dot = self.run_expect(
            argv![
                "graph",
                &cap.evidence,
                "--format",
                "dot",
                "-o",
                "graph-good.dot"
            ],
            0,
        )?;
        ensure(dot.stdout.is_empty(), "graph -o wrote to standard output")?;
        let dot_text = String::from_utf8_lossy(&self.read_out("graph-good.dot")?).into_owned();
        ensure(dot_text.contains("digraph"), "DOT output has no digraph")?;
        let changed = self.cap("changed")?;
        let oc = self.run_expect(argv!["graph", &changed.evidence, "--format", "json"], 0)?;
        self.json_of(&oc, Some("graph"), "graph changed")?;
        self.save("graph-changed.json", &oc.stdout)?;
        let od = self.run_expect(argv!["graph", &changed.evidence, "--format", "dot"], 0)?;
        self.save("graph-changed.dot", &od.stdout)?;

        let root = cap.root_process().ok_or("no root process")?;
        let root_node = format!("proc:{}", s(root, "/id").unwrap_or(""));
        let exe = "exe:/usr/bin/gzip";
        let clone_line = labelled_line(&labels, |o| {
            o.get("syscall").and_then(Value::as_str) == Some("clone")
        })
        .ok_or("no labelled clone line")?;
        let exec_line = labelled_line(&labels, |o| {
            o.get("syscall").and_then(Value::as_str) == Some("execve")
                && o.get("target").and_then(Value::as_str) == Some("/usr/bin/gzip")
        })
        .ok_or("no labelled gzip execve line")?;
        let edges = arr(&v, "/edges");
        let cited = |e: &Value| -> Result<Vec<u64>, String> {
            let mut lines = Vec::new();
            for id in arr(e, "/events") {
                let (_, l) = cap.resolve_local(id.as_str().unwrap_or(""))?;
                lines.extend(l);
            }
            ensure(!lines.is_empty(), "edge cites no events")?;
            Ok(lines)
        };
        if let Some(direct) = edges
            .iter()
            .find(|e| s(e, "/from") == Some(root_node.as_str()) && s(e, "/to") == Some(exe))
        {
            let l = cited(direct)?;
            return Ok(format!(
                "{root_node} -> {exe} directly, events on lines {l:?}"
            ));
        }
        let spawn = edges
            .iter()
            .find(|e| {
                s(e, "/from") == Some(root_node.as_str())
                    && s(e, "/kind") == Some("spawned")
                    && edges.iter().any(|x| {
                        s(x, "/from") == s(e, "/to")
                            && s(x, "/to") == Some(exe)
                            && s(x, "/kind") == Some("executed")
                    })
            })
            .ok_or_else(|| format!("no path {root_node} -spawned-> process -executed-> {exe}"))?;
        let child = s(spawn, "/to").unwrap_or("");
        let exec = edges
            .iter()
            .find(|x| {
                s(x, "/from") == Some(child)
                    && s(x, "/to") == Some(exe)
                    && s(x, "/kind") == Some("executed")
            })
            .ok_or("exec edge vanished")?;
        let sl = cited(spawn)?;
        let el = cited(exec)?;
        ensure(
            sl.contains(&clone_line),
            format!("spawn edge cites lines {sl:?}, labelled clone line {clone_line}"),
        )?;
        ensure(
            el.contains(&exec_line),
            format!("exec edge cites lines {el:?}, labelled execve line {exec_line}"),
        )?;
        Ok(format!(
            "{root_node} -spawned [{} {}, line {:?}]-> {child} -executed [{} {}, line {:?}]-> {exe}; DOT written",
            s(spawn, "/relation").unwrap_or(""),
            arr(spawn, "/events")
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","),
            sl,
            s(exec, "/relation").unwrap_or(""),
            arr(exec, "/events")
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","),
            el
        ))
    }

    fn fingerprint_equal(&mut self) -> Result<String, String> {
        let good = self.cap("good")?;
        let ren = self.cap("renumbered")?;
        let f = self.run_expect(argv!["fingerprint", &good.evidence, "--format", "json"], 0)?;
        let fv = self.json_of(&f, Some("fingerprint"), "fingerprint good")?;
        self.save("fingerprint-good.json", &f.stdout)?;
        let o = self.run_expect(
            argv![
                "fingerprint",
                &good.evidence,
                "--compare",
                &ren.evidence,
                "--format",
                "json"
            ],
            0,
        )?;
        let v = self.json_of(&o, None, "fingerprint compare renumbered")?;
        self.save("fingerprint-good-renumbered.json", &o.stdout)?;
        self.register_fp_sides(&v, "good-renumbered");
        ensure(
            s(&v, "/format") == Some("runfoil-fingerprint-comparison")
                && v.get("equal") == Some(&Value::Bool(true)),
            "comparison is not equal",
        )?;
        let lf = s(&v, "/left/fingerprint").unwrap_or("");
        ensure(
            !lf.is_empty()
                && Some(lf) == s(&v, "/right/fingerprint")
                && Some(lf) == s(&fv, "/fingerprint")
                && s(&v, "/left/capture_id") == Some(good.id.as_str())
                && s(&v, "/right/capture_id") == Some(ren.id.as_str()),
            "fingerprints or capture IDs are inconsistent",
        )?;
        let t = self.run_expect(
            argv!["fingerprint", &good.evidence, "--compare", &ren.evidence],
            0,
        )?;
        ensure(
            t.stdout_text().contains("EQUAL"),
            "text output does not say EQUAL",
        )?;
        self.run_expect(
            argv![
                "fingerprint",
                &ren.evidence,
                "--compare",
                "fingerprint-good.json"
            ],
            0,
        )?;
        Ok(format!(
            "exit 0 (json, text, saved document); {} = {} = runfoil-fp/1 {}...",
            good.id,
            ren.id,
            short(lf)
        ))
    }

    fn fingerprint_different(&mut self) -> Result<String, String> {
        let good = self.cap("good")?;
        let changed = self.cap("changed")?;
        let o = self.run_expect(
            argv![
                "fingerprint",
                &good.evidence,
                "--compare",
                &changed.evidence,
                "--format",
                "json"
            ],
            1,
        )?;
        let v = self.json_of(&o, None, "fingerprint compare changed")?;
        self.save("fingerprint-good-changed.json", &o.stdout)?;
        self.register_fp_sides(&v, "good-changed");
        let lf = s(&v, "/left/fingerprint").unwrap_or("");
        let rf = s(&v, "/right/fingerprint").unwrap_or("");
        ensure(
            v.get("equal") == Some(&Value::Bool(false))
                && !lf.is_empty()
                && !rf.is_empty()
                && lf != rf,
            "comparison is not 'different' with two distinct fingerprints",
        )?;
        let t = self.run_expect(
            argv![
                "fingerprint",
                &good.evidence,
                "--compare",
                &changed.evidence
            ],
            1,
        )?;
        ensure(
            t.stdout_text().contains("DIFFERENT"),
            "text output does not say DIFFERENT",
        )?;
        Ok(format!(
            "exit 1 (json and text); {}... vs {}...",
            short(lf),
            short(rf)
        ))
    }

    fn register_fp_sides(&mut self, v: &Value, label: &str) {
        for side in ["left", "right"] {
            if let Some(doc) = v.get(side) {
                self.register(
                    "fingerprint",
                    &format!("fingerprint {label} {side}"),
                    doc.clone(),
                );
            }
        }
    }

    // ----------------------------------------------------------------- item 6

    fn item6(&mut self) {
        self.check(
            6,
            "M6-ONE-BYTE",
            "one byte changed (JSON still valid, same length): verify exits 3 with hash_mismatch",
            Ctx::tamper_one_byte,
        );
        self.check(
            6,
            "M6-REMOVED-EVENT",
            "a referenced event removed, manifest unchanged: verify exits 3 with an integrity failure",
            |c| c.tamper_removed(false),
        );
        self.check(
            6,
            "M6-REMOVED-EVENT-RECOMPUTED",
            "the same removal with digest, length and event_count recomputed: integrity passes, structure fails with dangling_reference, exit 3",
            |c| c.tamper_removed(true),
        );
        self.check(
            6,
            "M6-MALFORMED-MANIFEST",
            "a manifest that is not JSON: verify exits 3 with malformed_manifest",
            |c| c.tamper_manifest("malformed-manifest", "malformed_manifest"),
        );
        self.check(
            6,
            "M6-UNSUPPORTED-MANIFEST",
            "a manifest with format_version 2: verify exits 3 with unsupported_manifest_version",
            |c| c.tamper_manifest("unsupported-manifest", "unsupported_manifest_version"),
        );
        self.check(
            6,
            "M6-MISSING-MANIFEST",
            "evidence without its manifest: verify exits 3 with missing_manifest",
            |c| c.tamper_manifest("missing-manifest", "missing_manifest"),
        );
        self.check(
            6,
            "M6-DANGLING-REFERENCE",
            "a process reference to a nonexistent event with digest, length and counts recomputed: integrity passes, the structural validator rejects exactly that reference (dangling_reference)",
            Ctx::tamper_dangling,
        );
        self.check(
            6,
            "M6-CAPTURE-ID-EDITED",
            "capture_id edited in a copy (one hex digit) with digest, length, counts and capture_id recomputed in the manifest: integrity passes, the structural check finds the ID not derived from the input digest and options (inconsistent_metadata), exit 3",
            Ctx::tamper_capture_id,
        );
        self.check(
            6,
            "M6-RECOMPUTE-CONTROL",
            "control: a consistent rewrite with a recomputed manifest verifies (the recomputation reproduces the preimage; an unkeyed digest proves consistency, not origin)",
            Ctx::tamper_control,
        );
        self.check(
            6,
            "M6-ANALYSIS-REFUSES",
            "diagnose and report refuse tampered bundles with exit 3 and nothing on standard output",
            Ctx::tamper_refusal,
        );
    }

    fn good_bundle(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let good = self.cap("good")?;
        let manifest = self.read_out(&format!("{}.manifest.json", good.evidence))?;
        Ok((good.bytes, manifest))
    }

    fn tamper_one_byte(&mut self) -> Result<String, String> {
        let (ev, man) = self.good_bundle()?;
        let t = tamper::change_one_byte(&ev)?;
        let changed = ev.iter().zip(&t.bytes).filter(|(a, b)| a != b).count();
        ensure(
            t.bytes.len() == ev.len()
                && changed == 1
                && serde_json::from_slice::<Value>(&t.bytes).is_ok(),
            "the tampered copy is not a one-byte, same-length, valid-JSON change",
        )?;
        let path = self.tamper_case("one-byte", &t.bytes, Some(&man))?;
        self.tampered.insert("one-byte", path.clone());
        let (code, v) = self.verify_json(&path, "verify one-byte")?;
        let classes = Ctx::error_classes(&v);
        ensure(
            code == Some(3)
                && s(&v, "/status") == Some("fail")
                && s(&v, "/integrity/status") == Some("fail")
                && classes.iter().any(|c| c == "hash_mismatch"),
            format!(
                "exit {}, integrity {}, classes {classes:?}",
                code_str(code),
                q(s(&v, "/integrity/status"))
            ),
        )?;
        let text = self.run(argv!["verify", &path]);
        ensure(
            text.code == Some(3),
            format!("text verify: {}", text.status()),
        )?;
        Ok(format!(
            "{} (valid JSON, same length); exit 3 (json and text); integrity fail; classes {classes:?}",
            t.what
        ))
    }

    fn tamper_removed(&mut self, recompute: bool) -> Result<String, String> {
        let (ev, man) = self.good_bundle()?;
        let t = tamper::remove_referenced_event(&ev)?;
        ensure(
            serde_json::from_slice::<Value>(&t.bytes).is_ok(),
            "tampered copy is not valid JSON",
        )?;
        let manifest = if recompute {
            tamper::recompute_manifest(&man, &t.bytes)?
        } else {
            man
        };
        let case = if recompute {
            "removed-event-recomputed"
        } else {
            "removed-event"
        };
        let path = self.tamper_case(case, &t.bytes, Some(&manifest))?;
        let (code, v) = self.verify_json(&path, &format!("verify {case}"))?;
        let classes = Ctx::error_classes(&v);
        let integrity = s(&v, "/integrity/status");
        let structure = s(&v, "/structure/status");
        if recompute {
            let at_pointer = arr(&v, "/errors").iter().any(|e| {
                s(e, "/class") == Some("dangling_reference")
                    && s(e, "/location") == t.pointer.as_deref()
            });
            ensure(
                code == Some(3)
                    && integrity == Some("pass")
                    && structure == Some("fail")
                    && at_pointer,
                format!(
                    "exit {}, integrity {}, structure {}, classes {classes:?} (expected dangling_reference at {})",
                    code_str(code),
                    q(integrity),
                    q(structure),
                    q(t.pointer.as_deref())
                ),
            )?;
            Ok(format!(
                "{}; manifest recomputed; exit 3; integrity pass, structure fail; classes {classes:?}",
                t.what
            ))
        } else {
            ensure(
                code == Some(3)
                    && integrity == Some("fail")
                    && classes
                        .iter()
                        .any(|c| c == "hash_mismatch" || c == "length_mismatch"),
                format!(
                    "exit {}, integrity {}, classes {classes:?}",
                    code_str(code),
                    q(integrity)
                ),
            )?;
            Ok(format!(
                "{}; exit 3; integrity fail; classes {classes:?}",
                t.what
            ))
        }
    }

    fn tamper_manifest(&mut self, case: &str, class: &str) -> Result<String, String> {
        let (ev, man) = self.good_bundle()?;
        let (manifest, what) = match case {
            "malformed-manifest" => (
                Some(tamper::malformed_manifest(&man)?),
                "manifest cut to half its length",
            ),
            "unsupported-manifest" => (
                Some(tamper::unsupported_manifest(&man, 2)?),
                "manifest format_version 1 -> 2",
            ),
            _ => (None, "manifest absent"),
        };
        let path = self.tamper_case(case, &ev, manifest.as_deref())?;
        let (code, v) = self.verify_json(&path, &format!("verify {case}"))?;
        let classes = Ctx::error_classes(&v);
        let first = classes.first().map(String::as_str);
        ensure(
            code == Some(3) && s(&v, "/status") == Some("fail") && first == Some(class),
            format!(
                "exit {}, status {}, classes {classes:?}, expected {class}",
                code_str(code),
                q(s(&v, "/status"))
            ),
        )?;
        Ok(format!(
            "{what}; exit 3; status fail; integrity {}; classes {classes:?}",
            s(&v, "/integrity/status").unwrap_or("?")
        ))
    }

    fn tamper_dangling(&mut self) -> Result<String, String> {
        let (ev, man) = self.good_bundle()?;
        let t = tamper::dangling_reference(&ev)?;
        let manifest = tamper::recompute_manifest(&man, &t.bytes)?;
        let path = self.tamper_case("dangling-reference", &t.bytes, Some(&manifest))?;
        self.tampered.insert("dangling", path.clone());
        let (code, v) = self.verify_json(&path, "verify dangling")?;
        let classes = Ctx::error_classes(&v);
        let locations: Vec<&str> = arr(&v, "/errors")
            .iter()
            .filter_map(|e| s(e, "/location"))
            .collect();
        ensure(
            code == Some(3)
                && s(&v, "/integrity/status") == Some("pass")
                && s(&v, "/structure/status") == Some("fail")
                && !classes.is_empty()
                && classes.iter().all(|c| c == "dangling_reference")
                && locations.iter().any(|l| Some(*l) == t.pointer.as_deref()),
            format!(
                "exit {}, integrity {}, structure {}, classes {classes:?}, locations {locations:?}, expected only dangling_reference at {}",
                code_str(code),
                q(s(&v, "/integrity/status")),
                q(s(&v, "/structure/status")),
                q(t.pointer.as_deref())
            ),
        )?;
        Ok(format!(
            "{}; digest, length and counts recomputed; exit 3; integrity pass, structure fail; errors {classes:?} at {locations:?}",
            t.what
        ))
    }

    fn tamper_capture_id(&mut self) -> Result<String, String> {
        let (ev, man) = self.good_bundle()?;
        let t = tamper::edit_capture_id(&ev)?;
        let manifest = tamper::recompute_manifest(&man, &t.bytes)?;
        let path = self.tamper_case("capture-id-edited", &t.bytes, Some(&manifest))?;
        let (code, v) = self.verify_json(&path, "verify capture-id-edited")?;
        let classes = Ctx::error_classes(&v);
        let locations: Vec<&str> = arr(&v, "/errors")
            .iter()
            .filter(|e| s(e, "/class") == Some("inconsistent_metadata"))
            .filter_map(|e| s(e, "/location"))
            .collect();
        ensure(
            code == Some(3)
                && s(&v, "/status") == Some("fail")
                && s(&v, "/integrity/status") == Some("pass")
                && classes.iter().any(|c| c == "inconsistent_metadata"),
            format!(
                "exit {}, status {}, integrity {}, classes {classes:?} (expected inconsistent_metadata with integrity pass)",
                code_str(code),
                q(s(&v, "/status")),
                q(s(&v, "/integrity/status"))
            ),
        )?;
        let text = self.run(argv!["verify", &path]);
        ensure(
            text.code == Some(3),
            format!("text verify: {}", text.status()),
        )?;
        Ok(format!(
            "{}; manifest recomputed (capture_id included); exit 3 (json and text); integrity pass; classes {classes:?} at {locations:?}",
            t.what
        ))
    }

    fn tamper_control(&mut self) -> Result<String, String> {
        let (ev, man) = self.good_bundle()?;
        let t = tamper::rename_source(&ev)?;
        let manifest = tamper::recompute_manifest(&man, &t.bytes)?;
        let path = self.tamper_case("recompute-control", &t.bytes, Some(&manifest))?;
        let (code, v) = self.verify_json(&path, "verify control")?;
        ensure(
            code == Some(0) && s(&v, "/status") == Some("pass"),
            format!(
                "exit {}, status {}, classes {:?}",
                code_str(code),
                q(s(&v, "/status")),
                Ctx::error_classes(&v)
            ),
        )?;
        Ok(format!(
            "{}; manifest recomputed; exit 0, status pass, provenance {}",
            t.what,
            s(&v, "/provenance/status").unwrap_or("?")
        ))
    }

    fn tamper_refusal(&mut self) -> Result<String, String> {
        let cases: Vec<(&str, std::path::PathBuf, &str)> = [
            ("one-byte", "hash_mismatch"),
            ("dangling", "dangling_reference"),
        ]
        .into_iter()
        .filter_map(|(k, class)| self.tampered.get(k).cloned().map(|p| (k, p, class)))
        .collect();
        ensure(
            cases.len() == 2,
            "a tampered bundle is missing (see M6-ONE-BYTE and M6-DANGLING-REFERENCE)",
        )?;
        let mut shown = Vec::new();
        for (case, path, class) in cases {
            for cmd in [
                argv!["diagnose", &path, "--format", "json"],
                argv!["report", &path, "--format", "markdown"],
            ] {
                let name = cmd[0].to_string_lossy().into_owned();
                let o = self.run(cmd);
                ensure(
                    o.code == Some(3)
                        && o.stdout.is_empty()
                        && o.error_class().as_deref() == Some(class),
                    format!(
                        "{name} on {case}: {}{}, stdout {} bytes",
                        o.status(),
                        class_suffix(&o),
                        o.stdout.len()
                    ),
                )?;
                shown.push(format!("{name} {case}: exit 3 error[{class}]"));
            }
        }
        Ok(shown.join("; "))
    }

    // ------------------------------------------------------------ secret scan

    /// Needles for the secret scan: every secret value of [`Ctx::secret_values`] in each
    /// encoding an output can give it (see [`scan::needles`]).
    pub fn secret_needles(&self) -> Result<Vec<scan::Needle>, String> {
        Ok(scan::needles(&self.secret_values()?))
    }

    /// The dummy marker and every secret value found on the labelled secret lines of the
    /// fixtures (each labelled line must yield one) and on any other line of an imported
    /// input.
    pub fn secret_values(&self) -> Result<Vec<String>, String> {
        let marker = s(&self.labels, "/dummy_secret").ok_or("labels.json has no dummy_secret")?;
        ensure(marker.len() >= 8, "dummy_secret is too short to scan for")?;
        let mut values = vec![marker.to_string()];
        for (key, fixture, _) in FIXTURES {
            let labels = self.fixture_labels(fixture)?;
            let cap = self.cap(key)?;
            for line in arr(&labels, "/secret_lines")
                .iter()
                .filter_map(Value::as_u64)
            {
                let raw = lines::line_bytes(&cap.raw, &cap.lines, line)
                    .ok_or_else(|| format!("{fixture}: secret line {line} does not exist"))?;
                let found = scan::secret_values_in_line(&String::from_utf8_lossy(&raw));
                ensure(
                    !found.is_empty(),
                    format!("{fixture}: no secret value recognized on labelled secret line {line}"),
                )?;
                for v in found {
                    if !values.contains(&v) {
                        values.push(v);
                    }
                }
            }
        }
        // Secret-bearing lines that are not labelled (the renumbered fixture has no
        // labels, and the generated variants derive from the fixtures) are covered too.
        for cap in self.caps.values() {
            for l in &cap.lines {
                let text = String::from_utf8_lossy(&cap.raw[l.start..l.end]);
                for v in scan::secret_values_in_line(&text) {
                    if !values.contains(&v) {
                        values.push(v);
                    }
                }
            }
        }
        Ok(values)
    }

    /// Render every event and the summary view of the good and changed evidence with
    /// `runfoil inspect` (text and JSON) so the secret scan covers them too.
    fn inspect_everything(&mut self) -> Result<usize, String> {
        let mut runs = 0;
        for key in ["good", "changed"] {
            let cap = self.cap(key)?;
            for fmt in ["text", "json"] {
                self.run_expect(argv!["inspect", &cap.evidence, "--format", fmt], 0)?;
                runs += 1;
            }
            let ids: Vec<String> = cap
                .events()
                .iter()
                .filter_map(|e| s(e, "/id").map(str::to_string))
                .collect();
            for id in &ids {
                for fmt in ["text", "json"] {
                    self.run_expect(
                        argv!["inspect", &cap.evidence, "--event", id, "--format", fmt],
                        0,
                    )?;
                    runs += 1;
                }
            }
        }
        Ok(runs)
    }

    fn secret_scan(&mut self) -> Result<String, String> {
        let inspected = self.inspect_everything()?;
        let values = self.secret_values()?.len();
        let needles = self.secret_needles()?;
        let marker = s(&self.labels, "/dummy_secret")
            .unwrap_or("")
            .as_bytes()
            .to_vec();
        let in_inputs: usize = self
            .caps
            .values()
            .map(|c| scan::find_all(&c.raw, &marker).len())
            .sum();
        ensure(
            in_inputs > 0,
            "the dummy secret does not occur in the raw inputs; the scan would prove nothing",
        )?;
        let files = self.out_files();
        let mut artifacts: Vec<(String, Vec<u8>)> = files;
        let file_count = artifacts.len();
        for t in &self.transcripts {
            artifacts.push((format!("stdout of `{}`", t.label), t.stdout.clone()));
            artifacts.push((format!("stderr of `{}`", t.label), t.stderr.clone()));
        }
        let total_bytes: usize = artifacts.iter().map(|(_, b)| b.len()).sum();
        let hits = scan::scan(
            artifacts.iter().map(|(n, b)| (n.as_str(), b.as_slice())),
            &needles,
        );
        if !hits.is_empty() {
            let shown: Vec<String> = hits
                .iter()
                .take(8)
                .map(|h| format!("{} in {} at byte {}", h.needle, h.artifact, h.offset))
                .collect();
            return Err(format!("{} hits: {}", hits.len(), shown.join("; ")));
        }
        Ok(format!(
            "0 hits; {} needles ({values} distinct secret values incl. the dummy marker, each plain, hex, Markdown-, HTML- and JSON-escaped where that differs) over {file_count} files and {} command outputs ({total_bytes} bytes, incl. {inspected} inspect views of every event); marker occurs {in_inputs} times in the raw inputs; inspect --source output is excluded by design (raw lines)",
            needles.len(),
            self.transcripts.len() * 2
        ))
    }
}

/// Resolve one hand-labelled observation against a capture (exact lines, no tolerance).
pub fn resolve_observation(cap: &Capture, o: &Value) -> Result<String, String> {
    let lines: Vec<u64> = match o.get("lines").and_then(Value::as_array) {
        Some(a) => a.iter().filter_map(Value::as_u64).collect(),
        None => o.get("line").and_then(Value::as_u64).into_iter().collect(),
    };
    let tag = format!(
        "L{}",
        lines
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("+")
    );
    ensure(!lines.is_empty(), format!("{tag}: label has no line"))?;
    let evs: Vec<&Value> = cap
        .events()
        .iter()
        .filter(|e| span_lines(e).iter().any(|l| lines.contains(l)))
        .collect();
    let [ev] = evs.as_slice() else {
        return Err(format!(
            "{tag}: {} events touch the labelled line(s)",
            evs.len()
        ));
    };
    let id = s(ev, "/id").unwrap_or("?");
    let got = span_lines(ev);
    ensure(
        got == lines,
        format!("{tag}: {id} has spans on lines {got:?}"),
    )?;
    cap.resolve_local(id)?;
    if o.get("kind").and_then(Value::as_str) == Some("exit") {
        let code = o
            .get("exit_code")
            .and_then(Value::as_i64)
            .ok_or(format!("{tag}: no exit_code"))?;
        let args_ok = arr(ev, "/args") == [serde_json::json!({"t": "int", "v": code})];
        let proc_id = s(ev, "/process").unwrap_or("");
        let p = cap
            .process(proc_id)
            .ok_or(format!("{tag}: process {proc_id} missing"))?;
        ensure(
            s(ev, "/kind") == Some("exit")
                && args_ok
                && s(p, "/exit/event") == Some(id)
                && p.pointer("/exit/code").and_then(Value::as_i64) == Some(code),
            format!("{tag}: {id} is not the exit record of {proc_id} with code {code}"),
        )?;
        return Ok(format!("{tag}->{id} exit {code}"));
    }
    let want_name = o.get("syscall").and_then(Value::as_str).unwrap_or("");
    let want_outcome = o.get("outcome").and_then(Value::as_str).unwrap_or("");
    let want_errno = o.get("errno").and_then(Value::as_str);
    let errno = s(ev, "/ret/errno");
    ensure(
        s(ev, "/kind") == Some("syscall") && s(ev, "/name") == Some(want_name),
        format!("{tag}: {id} is {:?}, labelled {want_name}", s(ev, "/name")),
    )?;
    ensure(
        s(ev, "/outcome") == Some(want_outcome) && errno == want_errno,
        format!(
            "{tag}: {id} outcome {:?} errno {errno:?}, labelled {want_outcome} {want_errno:?}",
            s(ev, "/outcome")
        ),
    )?;
    if let Some(t) = o.get("target").and_then(Value::as_str) {
        ensure(
            target_matches(ev, t),
            format!("{tag}: {id} does not name the target {t}"),
        )?;
    }
    Ok(format!(
        "{tag}->{id} {want_name} {want_outcome}{}",
        want_errno.map(|e| format!(" {e}")).unwrap_or_default()
    ))
}

/// Whether an event's arguments or return value name `target`: a path, `fd N (PATH)`
/// for an annotated descriptor, or `ADDRESS:PORT` for a socket address.
pub fn target_matches(ev: &Value, target: &str) -> bool {
    let mut strs: Vec<String> = Vec::new();
    let mut ints: Vec<i64> = Vec::new();
    let mut fds: Vec<(i64, String)> = Vec::new();
    collect_args(
        ev.get("args").unwrap_or(&Value::Null),
        &mut strs,
        &mut ints,
        &mut fds,
    );
    if let Some(p) = s(ev, "/ret/fd_path") {
        strs.push(p.to_string());
    }
    if let Some(rest) = target.strip_prefix("fd ") {
        let Some((n, path)) = rest.split_once(" (") else {
            return false;
        };
        let path = path.strip_suffix(')').unwrap_or(path);
        return n
            .parse::<i64>()
            .is_ok_and(|n| fds.iter().any(|(v, p)| *v == n && p == path));
    }
    if !target.starts_with('/')
        && let Some((addr, port)) = target.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return strs.iter().any(|s| s == addr)
            && port.parse::<i64>().is_ok_and(|p| ints.contains(&p));
    }
    strs.iter().any(|s| s == target)
}

fn collect_args(
    v: &Value,
    strs: &mut Vec<String>,
    ints: &mut Vec<i64>,
    fds: &mut Vec<(i64, String)>,
) {
    match v {
        Value::Array(items) => {
            for i in items {
                collect_args(i, strs, ints, fds);
            }
        }
        Value::Object(map) => {
            match map.get("t").and_then(Value::as_str) {
                Some("str") => {
                    strs.extend(map.get("v").and_then(Value::as_str).map(str::to_string))
                }
                Some("int") => ints.extend(map.get("v").and_then(Value::as_i64)),
                Some("fd") => {
                    if let (Some(n), Some(p)) = (
                        map.get("v").and_then(Value::as_i64),
                        map.get("path").and_then(Value::as_str),
                    ) {
                        fds.push((n, p.to_string()));
                        strs.push(p.to_string());
                    }
                }
                _ => {}
            }
            for (k, child) in map {
                if k != "t" {
                    collect_args(child, strs, ints, fds);
                }
            }
        }
        _ => {}
    }
}

/// The first labelled line of an observation matching `pred`.
fn labelled_line(labels: &Value, pred: impl Fn(&Value) -> bool) -> Option<u64> {
    arr(labels, "/observations")
        .iter()
        .find(|o| pred(o))
        .and_then(|o| {
            o.get("line")
                .and_then(Value::as_u64)
                .or_else(|| arr(o, "/lines").first().and_then(Value::as_u64))
        })
}

/// Event references of the variants under `pointer` (an array of `{outcome, errno,
/// events}`), requiring a variant with the given outcome and errno.
fn variant_refs(
    entry: &Value,
    pointer: &str,
    outcome: Option<&str>,
    errno: Option<&str>,
) -> Result<Vec<String>, String> {
    let variants = arr(entry, pointer);
    let v = variants
        .iter()
        .find(|v| outcome.is_none_or(|o| s(v, "/outcome") == Some(o)) && s(v, "/errno") == errno)
        .ok_or_else(|| {
            format!(
                "no {pointer} variant with outcome {outcome:?} errno {errno:?} for {}",
                s(entry, "/target").unwrap_or("?")
            )
        })?;
    let refs: Vec<String> = arr(v, "/events")
        .iter()
        .filter_map(|e| e.as_str().map(str::to_string))
        .collect();
    ensure(
        !refs.is_empty(),
        format!("{pointer} variant cites no events"),
    )?;
    Ok(refs)
}

/// Resolve every reference in `cap` and require one at `line`.
fn refs_at_line(cap: &Capture, refs: &[String], line: u64) -> Result<String, String> {
    let mut found = false;
    let mut shown = Vec::new();
    for r in refs {
        let (_, lines) = cap.resolve_qref(r)?;
        found |= lines.first() == Some(&line);
        shown.push(format!("{r} line {}", lines.first().copied().unwrap_or(0)));
    }
    ensure(
        found,
        format!("no reference at labelled line {line}: {shown:?}"),
    )?;
    Ok(shown.join(", "))
}

/// Qualified references on the two sides of diff-like entries.
fn side_refs(v: &Value, sections: &[&str], left: &str, right: &str) -> (Vec<String>, Vec<String>) {
    let mut l = Vec::new();
    let mut r = Vec::new();
    for sec in sections {
        for e in arr(v, &format!("/{sec}")) {
            for (side, out) in [(left, &mut l), (right, &mut r)] {
                for variant in arr(e, &format!("/{side}")) {
                    out.extend(
                        arr(variant, "/events")
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_string)),
                    );
                }
            }
        }
    }
    (l, r)
}

/// The role of a capture's root process (its executable).
fn role_of_root(cap: &Capture) -> String {
    cap.root_process()
        .and_then(|p| s(p, "/executable"))
        .unwrap_or("?")
        .to_string()
}

/// Visit every evidence reference object (`{ref, event, resolved, source}`) in a report.
fn walk_refs(v: &Value, f: &mut dyn FnMut(&Value)) {
    match v {
        Value::Object(map) => {
            if map.contains_key("ref") && map.contains_key("resolved") && map.contains_key("event")
            {
                f(v);
            }
            for child in map.values() {
                walk_refs(child, f);
            }
        }
        Value::Array(items) => {
            for i in items {
                walk_refs(i, f);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const RAW: &str = "100  1.000000 openat(AT_FDCWD, \"/etc/app.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)\n\
100  1.000100 wait4(101,  <unfinished ...>\n\
101  1.000200 write(2</dev/pts/0>, \"x\", 1) = 1\n\
100  1.000300 <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 101\n\
100  1.000400 connect(5, {sa_family=AF_INET, sin_port=htons(7070), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = 0\n\
100  1.000500 +++ exited with 3 +++\n";

    const CAP_ID: &str = "cap-00112233445566ff";

    fn span(spans: &[lines::LineSpan], n: usize) -> Value {
        let l = spans[n - 1];
        json!({"line": l.line, "byte_start": l.start, "byte_end": l.end})
    }

    fn capture() -> Capture {
        let raw = RAW.as_bytes().to_vec();
        let sp = lines::line_spans(&raw);
        let ok = json!({"raw": "0", "value": 0, "errno": null, "fd_path": null});
        let doc = json!({
            "format": "runfoil-evidence",
            "processes": [
                {"id": "p1", "pid": 100, "tasks": [100], "parent": {"process": null, "event": null},
                 "first_event": "e1", "exit": {"kind": "exited", "code": 3, "event": "e5"}},
                {"id": "p2", "pid": 101, "tasks": [101], "parent": {"process": "p1", "event": "e2"},
                 "first_event": "e3", "exit": null}
            ],
            "events": [
                {"id": "e1", "source": [span(&sp, 1)], "process": "p1", "kind": "syscall", "name": "openat",
                 "args": [{"t": "sym", "v": "AT_FDCWD"}, {"t": "str", "v": "/etc/app.conf"}],
                 "ret": {"raw": "-1", "value": -1, "errno": "ENOENT", "fd_path": null}, "outcome": "failed"},
                {"id": "e2", "source": [span(&sp, 2), span(&sp, 4)], "process": "p1", "kind": "syscall",
                 "name": "wait4", "args": [{"t": "int", "v": 101}], "ret": ok, "outcome": "completed"},
                {"id": "e3", "source": [span(&sp, 3)], "process": "p2", "kind": "syscall", "name": "write",
                 "args": [{"t": "fd", "v": 2, "path": "/dev/pts/0"}, {"t": "redacted", "reason": "payload"}],
                 "ret": ok, "outcome": "completed"},
                {"id": "e4", "source": [span(&sp, 5)], "process": "p1", "kind": "syscall", "name": "connect",
                 "args": [{"t": "fd", "v": 5, "path": "TCP:[1]"}, {"t": "struct", "v": [
                     {"k": "sin_port", "v": {"t": "call", "name": "htons", "args": [{"t": "int", "v": 7070}]}},
                     {"k": "sin_addr", "v": {"t": "call", "name": "inet_addr", "args": [{"t": "str", "v": "127.0.0.1"}]}}
                 ]}, {"t": "int", "v": 16}],
                 "ret": ok, "outcome": "completed"},
                {"id": "e5", "source": [span(&sp, 6)], "process": "p1", "kind": "exit", "name": "exit",
                 "args": [{"t": "int", "v": 3}], "ret": null, "outcome": "completed"}
            ]
        });
        Capture {
            key: "demo".into(),
            raw_name: "demo.strace".into(),
            raw_path: "demo.strace".into(),
            raw: raw.clone(),
            lines: sp,
            evidence: "demo.json".into(),
            bytes: doc.to_string().into_bytes(),
            doc,
            id: CAP_ID.into(),
        }
    }

    #[test]
    fn observations_resolve_only_at_the_exact_lines() {
        let cap = capture();
        let ok = |o: Value| resolve_observation(&cap, &o);
        assert_eq!(
            ok(json!({"line": 1, "syscall": "openat", "target": "/etc/app.conf", "outcome": "failed", "errno": "ENOENT"}))
                .unwrap(),
            "L1->e1 openat failed ENOENT"
        );
        assert_eq!(
            ok(json!({"lines": [2, 4], "syscall": "wait4", "outcome": "completed"})).unwrap(),
            "L2+4->e2 wait4 completed"
        );
        assert!(ok(json!({"line": 3, "syscall": "write", "target": "fd 2 (/dev/pts/0)", "outcome": "completed"})).is_ok());
        assert!(ok(json!({"line": 5, "syscall": "connect", "target": "127.0.0.1:7070", "outcome": "completed"})).is_ok());
        assert_eq!(
            ok(json!({"line": 6, "kind": "exit", "exit_code": 3})).unwrap(),
            "L6->e5 exit 3"
        );

        // Off by one line: no tolerance.
        assert!(ok(json!({"line": 2, "syscall": "openat", "target": "/etc/app.conf", "outcome": "failed", "errno": "ENOENT"})).is_err());
        // Only one half of the unfinished/resumed pair, or a pair that spans two events.
        assert!(ok(json!({"line": 2, "syscall": "wait4", "outcome": "completed"})).is_err());
        assert!(ok(json!({"lines": [2, 3], "syscall": "wait4", "outcome": "completed"})).is_err());
        // Wrong errno, outcome, target, descriptor, port or exit code.
        assert!(ok(json!({"line": 1, "syscall": "openat", "target": "/etc/app.conf", "outcome": "failed", "errno": "EACCES"})).is_err());
        assert!(ok(json!({"line": 1, "syscall": "openat", "target": "/etc/app.conf", "outcome": "completed"})).is_err());
        assert!(ok(json!({"line": 1, "syscall": "openat", "target": "/etc/other.conf", "outcome": "failed", "errno": "ENOENT"})).is_err());
        assert!(ok(json!({"line": 3, "syscall": "write", "target": "fd 1 (/dev/pts/0)", "outcome": "completed"})).is_err());
        assert!(ok(json!({"line": 5, "syscall": "connect", "target": "127.0.0.1:7071", "outcome": "completed"})).is_err());
        assert!(ok(json!({"line": 6, "kind": "exit", "exit_code": 0})).is_err());
        assert!(ok(json!({"line": 99, "kind": "exit", "exit_code": 3})).is_err());
    }

    #[test]
    fn recorded_spans_must_match_the_raw_bytes() {
        let mut cap = capture();
        assert!(cap.resolve_local("e1").is_ok());
        cap.doc["events"][0]["source"][0]["byte_end"] = json!(cap.lines[0].end + 1);
        let err = cap.resolve_local("e1").unwrap_err();
        assert!(err.contains("raw input has"), "{err}");
        assert!(
            resolve_observation(
                &cap,
                &json!({"line": 1, "syscall": "openat", "outcome": "failed", "errno": "ENOENT"})
            )
            .is_err()
        );
    }

    #[test]
    fn qualified_references_must_name_their_capture() {
        let cap = capture();
        assert_eq!(
            cap.resolve_qref(&format!("{CAP_ID}:e2")).unwrap().1,
            vec![2, 4]
        );
        let foreign = cap.resolve_qref("cap-ffffffffffffffff:e2").unwrap_err();
        assert!(foreign.contains("expected"), "{foreign}");
        assert!(cap.resolve_qref(&format!("{CAP_ID}:e9")).is_err());
        assert!(cap.resolve_qref("e2").is_err());
        let refs = vec![format!("{CAP_ID}:e1"), format!("{CAP_ID}:e2")];
        assert!(refs_at_line(&cap, &refs, 2).is_ok());
        assert!(refs_at_line(&cap, &refs, 4).is_err());
    }

    #[test]
    fn target_matching_forms() {
        let cap = capture();
        let ev = |id: &str| cap.event(id).unwrap().clone();
        assert!(target_matches(&ev("e1"), "/etc/app.conf"));
        assert!(!target_matches(&ev("e1"), "/etc/app.con"));
        assert!(target_matches(&ev("e3"), "fd 2 (/dev/pts/0)"));
        assert!(!target_matches(&ev("e3"), "fd 2 (/dev/pts/1)"));
        assert!(target_matches(&ev("e4"), "127.0.0.1:7070"));
        assert!(!target_matches(&ev("e4"), "127.0.0.2:7070"));
        // A returned descriptor's path counts as a target.
        let opened = json!({"args": [], "ret": {"fd_path": "/var/x"}});
        assert!(target_matches(&opened, "/var/x"));
    }

    #[test]
    fn diff_variants_sides_and_report_references() {
        let entry = json!({
            "target": "/etc/app.conf",
            "left": [{"outcome": "completed", "errno": null, "events": ["cap-0000000000000001:e1"]}],
            "right": [{"outcome": "failed", "errno": "ENOENT", "events": ["cap-0000000000000002:e1"]}]
        });
        assert_eq!(
            variant_refs(&entry, "/right", Some("failed"), Some("ENOENT")).unwrap(),
            vec!["cap-0000000000000002:e1".to_string()]
        );
        assert!(variant_refs(&entry, "/right", Some("failed"), Some("EACCES")).is_err());
        assert!(variant_refs(&entry, "/left", Some("failed"), None).is_err());
        let doc = json!({"added": [], "modified": [entry]});
        let (l, r) = side_refs(&doc, &["added", "modified"], "left", "right");
        assert_eq!(l, vec!["cap-0000000000000001:e1".to_string()]);
        assert_eq!(r, vec!["cap-0000000000000002:e1".to_string()]);
        let report = json!({"findings": {"items": [{"evidence": [
            {"ref": "cap-0000000000000002:e1", "event": "e1", "resolved": true, "source": []},
            {"nested": {"ref": "cap-0000000000000002:e3", "event": "e3", "resolved": false}}
        ]}]}});
        let mut seen = Vec::new();
        walk_refs(&report, &mut |v| {
            seen.push(s(v, "/ref").unwrap_or("").to_string())
        });
        assert_eq!(seen, ["cap-0000000000000002:e1", "cap-0000000000000002:e3"]);
        let labels = json!({"observations": [
            {"line": 3, "syscall": "write"},
            {"lines": [2, 4], "syscall": "wait4"}
        ]});
        assert_eq!(
            labelled_line(&labels, |o| s(o, "/syscall") == Some("wait4")),
            Some(2)
        );
        assert_eq!(
            labelled_line(&labels, |o| s(o, "/syscall") == Some("read")),
            None
        );
    }

    #[test]
    fn capture_navigation() {
        let cap = capture();
        assert_eq!(s(cap.root_process().unwrap(), "/id"), Some("p1"));
        assert_eq!(role_of_root(&cap), "?");
        assert_eq!(cap.events_on_line(4).len(), 1);
        assert_eq!(span_lines(cap.event("e2").unwrap()), vec![2, 4]);
        assert!(cap.process("p3").is_none());
    }
}
