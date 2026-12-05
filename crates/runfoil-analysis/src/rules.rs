//! Static rule catalog (`runfoil-rules/1`).
//!
//! Rule IDs are stable: `RF-D###` for diagnostic rules (what failed and why the workload may
//! be broken) and `RF-B###` for behavioral rules (security-relevant behavior, reported
//! independently of success or failure). A rule's `version` is incremented whenever its
//! matching logic or the meaning of its output changes; [`RULESET_VERSION`] changes
//! whenever any rule version changes.
//!
//! ATT&CK mappings are deliberately omitted: they cannot be verified against an
//! authoritative version offline, and an unverifiable mapping would overstate what a system
//! call trace shows.
//!
//! The full catalog (with matching details, severities and the root-cause policy) is
//! documented in `docs/DETECTION_ENGINE.md`.

use runfoil_core::version::{RULES_FORMAT, RULES_FORMAT_VERSION};
use runfoil_core::{Confidence, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Version of the rule set as a whole. Recorded in every diagnosis.
pub const RULESET_VERSION: &str = "2";

/// RF-D001: missing executable / exec failure.
pub const RF_D001: &str = "RF-D001";
/// RF-D002: missing file or configuration.
pub const RF_D002: &str = "RF-D002";
/// RF-D003: permission denied.
pub const RF_D003: &str = "RF-D003";
/// RF-D004: missing shared library / dependency.
pub const RF_D004: &str = "RF-D004";
/// RF-D005: connection failure or unresolved connection attempt.
pub const RF_D005: &str = "RF-D005";
/// RF-D006: abnormal termination.
pub const RF_D006: &str = "RF-D006";
/// RF-D007: failed child initialization.
pub const RF_D007: &str = "RF-D007";
/// RF-D008: resource exhaustion.
pub const RF_D008: &str = "RF-D008";
/// RF-D009: incomplete evidence.
pub const RF_D009: &str = "RF-D009";
/// RF-B001: execution from a temporary directory.
pub const RF_B001: &str = "RF-B001";
/// RF-B002: sensitive file access.
pub const RF_B002: &str = "RF-B002";
/// RF-B003: configuration modification.
pub const RF_B003: &str = "RF-B003";
/// RF-B004: new file creation.
pub const RF_B004: &str = "RF-B004";
/// RF-B005: credential change.
pub const RF_B005: &str = "RF-B005";
/// RF-B006: writable and executable memory.
pub const RF_B006: &str = "RF-B006";

/// Metadata of one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMeta {
    /// Stable rule ID (`RF-D001`, `RF-B002`, ...).
    pub id: String,
    /// Rule version, incremented when matching logic or output meaning changes.
    pub version: u32,
    /// Short title.
    pub title: String,
    /// Diagnostic or behavioral.
    pub kind: RuleKind,
    /// Category; determines the ranking group (see [`RuleCategory::rank_group`]).
    pub category: RuleCategory,
    /// Derived operation kinds (`op:<kind>`), syscalls (`syscall:<name>`) or document
    /// fields (`doc:<field>`) the rule reads.
    pub prerequisites: Vec<String>,
    /// Outcome conditions under which the rule matches, and negative controls.
    pub outcome_requirements: Vec<String>,
    /// Highest severity a finding of this rule can have. Individual findings may be lower
    /// (documented in `outcome_requirements`). Severity is independent of confidence.
    pub severity: Severity,
    /// Default confidence class of a finding's statement.
    pub confidence: Confidence,
    /// Common benign reasons for a match.
    pub benign_explanations: Vec<String>,
    /// What the rule cannot see or establish.
    pub limitations: Vec<String>,
    /// Generic verification or remediation steps (findings add specific ones).
    pub next_steps: Vec<String>,
}

/// Rule kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Explains failures of the traced workload.
    Diagnostic,
    /// Reports security-relevant behavior regardless of success.
    Behavioral,
}

/// Rule category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    /// A program could not be executed.
    MissingExecutable,
    /// A file or configuration was missing.
    MissingFile,
    /// A shared library or other runtime dependency was missing.
    MissingDependency,
    /// An operation was denied.
    Permission,
    /// A resource limit was hit.
    Resource,
    /// A spawned child failed to initialize.
    ChildInitialization,
    /// A connection failed or its outcome is unknown.
    Connection,
    /// A process terminated abnormally.
    Termination,
    /// The evidence is incomplete.
    EvidenceCoverage,
    /// Program execution from a risky location.
    Execution,
    /// Access to credential or policy files.
    SensitiveAccess,
    /// Configuration changes.
    ConfigurationChange,
    /// New files.
    FileCreation,
    /// Credential or privilege changes.
    CredentialChange,
    /// Memory protection.
    MemoryProtection,
}

impl RuleCategory {
    /// Ranking group (lower ranks first): 0 missing executable/configuration/dependency,
    /// 1 permission and resource failures, 2 failed child initialization, 3 connection
    /// failures, 4 abnormal termination, 5 evidence coverage, 6 behavioral.
    pub fn rank_group(self) -> u8 {
        match self {
            RuleCategory::MissingExecutable
            | RuleCategory::MissingFile
            | RuleCategory::MissingDependency => 0,
            RuleCategory::Permission | RuleCategory::Resource => 1,
            RuleCategory::ChildInitialization => 2,
            RuleCategory::Connection => 3,
            RuleCategory::Termination => 4,
            RuleCategory::EvidenceCoverage => 5,
            RuleCategory::Execution
            | RuleCategory::SensitiveAccess
            | RuleCategory::ConfigurationChange
            | RuleCategory::FileCreation
            | RuleCategory::CredentialChange
            | RuleCategory::MemoryProtection => 6,
        }
    }
}

/// The exported catalog document (`runfoil-rules/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCatalog {
    /// Always `runfoil-rules`.
    pub format: String,
    /// Always 1.
    pub format_version: u32,
    /// [`RULESET_VERSION`].
    pub ruleset_version: String,
    /// Rules sorted by ID.
    pub rules: Vec<RuleMeta>,
}

impl RuleCatalog {
    /// The catalog as a JSON value.
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// Every rule, sorted by ID.
pub fn catalog() -> Vec<RuleMeta> {
    let mut rules: Vec<RuleMeta> = SPECS.iter().map(Spec::to_meta).collect();
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    rules
}

/// The catalog document for export.
pub fn catalog_document() -> RuleCatalog {
    RuleCatalog {
        format: RULES_FORMAT.to_string(),
        format_version: RULES_FORMAT_VERSION,
        ruleset_version: RULESET_VERSION.to_string(),
        rules: catalog(),
    }
}

/// Metadata of rule `id`, if it exists.
pub fn rule(id: &str) -> Option<RuleMeta> {
    SPECS.iter().find(|s| s.id == id).map(Spec::to_meta)
}

/// Static parts of a rule used internally by the diagnosis engine.
pub(crate) struct Spec {
    pub(crate) id: &'static str,
    pub(crate) version: u32,
    pub(crate) title: &'static str,
    pub(crate) kind: RuleKind,
    pub(crate) category: RuleCategory,
    prerequisites: &'static [&'static str],
    outcome_requirements: &'static [&'static str],
    severity: Severity,
    confidence: Confidence,
    pub(crate) benign: &'static [&'static str],
    limitations: &'static [&'static str],
    pub(crate) next_steps: &'static [&'static str],
    pub(crate) why: &'static str,
}

impl Spec {
    fn to_meta(&self) -> RuleMeta {
        let own = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        RuleMeta {
            id: self.id.to_string(),
            version: self.version,
            title: self.title.to_string(),
            kind: self.kind,
            category: self.category,
            prerequisites: own(self.prerequisites),
            outcome_requirements: own(self.outcome_requirements),
            severity: self.severity,
            confidence: self.confidence,
            benign_explanations: own(self.benign),
            limitations: own(self.limitations),
            next_steps: own(self.next_steps),
        }
    }
}

/// Static spec of rule `id`.
pub(crate) fn spec(id: &str) -> Option<&'static Spec> {
    SPECS.iter().find(|s| s.id == id)
}

const COMMON_TRACE_LIMITS: &str = "System calls show what the kernel was asked and answered; program intent, file contents and error message text (payloads are redacted) are not visible.";

pub(crate) static SPECS: [Spec; 15] = [
    Spec {
        id: RF_D001,
        version: 2,
        title: "Program could not be executed",
        kind: RuleKind::Diagnostic,
        category: RuleCategory::MissingExecutable,
        prerequisites: &["op:exec", "syscall:execve", "syscall:execveat"],
        outcome_requirements: &[
            "exec outcome failed (any errno); consecutive attempts of the same file name in one process (a PATH search) form one finding",
            "negative control: a later successful exec of the same file name in the same process (the search succeeded) produces no finding",
            "root-cause language only when the same process later terminates abnormally, no other process is recorded sending the signal that ended it, and this failure is the selected primary candidate (see DETECTION_ENGINE.md); otherwise an observation of medium severity",
        ],
        severity: Severity::High,
        confidence: Confidence::Verified,
        benign: &[
            "Shells and execvp() try every PATH entry; failures before the final successful attempt are normal.",
            "Programs probe for optional helper tools and continue without them.",
        ],
        limitations: &[
            "A program image that runs but fails internally is not an exec failure.",
            COMMON_TRACE_LIMITS,
        ],
        next_steps: &[
            "Check that the program is installed at the expected path and is executable (`command -v <name>`, `ls -l <path>`).",
            "Check the PATH and interpreter (`#!` line) of the program in the traced environment.",
        ],
        why: "A program that cannot be executed never starts; the caller usually reports an error or exits with status 126 or 127.",
    },
    Spec {
        id: RF_D002,
        version: 2,
        title: "Missing file or configuration",
        kind: RuleKind::Diagnostic,
        category: RuleCategory::MissingFile,
        prerequisites: &["op:open_read", "op:open_write_capable", "op:probe"],
        outcome_requirements: &[
            "open/stat/access/readlink outcome failed with ENOENT or ENOTDIR on a non-library path; failures of the same path in one process form one finding",
            "a later failed open of the same or a related file name (app.conf.local / app.conf, app.conf / app.conf.default; never the extension-less stem app) at another location in the same process joins the first location's finding (a search path of alternatives)",
            "negative control: a later successful open, exec or probe of the same file name (in its path argument or its kernel-resolved -y path) in the same process (a search path that succeeded) produces no finding; directories (O_DIRECTORY opens, stat results showing a directory) and the process's own program image never count as a fallback",
            "a later successful access of a related file name (a prefix that keeps an extension, or an extension of the name) is only a possible fallback: the finding is kept as an info observation that cites it and is a weak root-cause candidate",
            "well-known optional runtime lookups (gettext catalogs */LC_MESSAGES/*.mo, locale data, the iconv module list, CPython's pyvenv.cfg, pybuilddir.txt and pythonNN.zip) are info observations and root-cause candidates of the lowest tier",
            "negative control: the dynamic loader's own probes (/etc/ld.so.preload, glibc-hwcaps search directories) are never reported",
            "root-cause language only when the same process later terminates abnormally, no other process is recorded sending the signal that ended it, and this failure is the selected primary candidate; otherwise the statement is the verified observation only",
            "severity: high as a root cause (low when the candidate is an optional lookup); medium for a failed open in a process that terminated abnormally; low for other failed opens; info for failed probes (stat/access), optional lookups and failures with a possible fallback",
        ],
        severity: Severity::High,
        confidence: Confidence::Verified,
        benign: &[
            "Programs probe optional files (local overrides, per-user configuration, caches) and continue with defaults when they are absent.",
            "Search paths are tried in order; a failure is harmless when another location succeeds.",
        ],
        limitations: &[
            "Whether the file is required cannot be read from the trace; only later termination and fallbacks are considered.",
            "A fallback is matched by file name only: an unrelated file with the same name at another location counts as a fallback, and a file with a related name counts only as a possible fallback.",
            COMMON_TRACE_LIMITS,
        ],
        next_steps: &[
            "Confirm whether the path should exist on this host (package ownership, deployment manifest, documentation).",
            "Compare against a known-good run (`runfoil diff` or `runfoil baseline compare`).",
        ],
        why: "A required file or configuration that cannot be opened usually stops the program or makes it fall back to unintended defaults.",
    },
    Spec {
        id: RF_D003,
        version: 2,
        title: "Permission denied",
        kind: RuleKind::Diagnostic,
        category: RuleCategory::Permission,
        prerequisites: &[
            "op:* (any derived operation except exec, which RF-D001 owns, and loader probes, which RF-D004 owns)",
        ],
        outcome_requirements: &[
            "outcome failed with EACCES or EPERM; failures of the same action on the same target in one process form one finding",
            "negative control: for opens and probes, a later successful open, exec or probe of the same file name in the same process (for example a read-only retry) produces no finding",
            "root-cause language only when the same process later terminates abnormally, no other process is recorded sending the signal that ended it, and this failure is the selected primary candidate",
            "severity: high as a root cause; medium for other denied actions; low for denied probes (access/stat)",
        ],
        severity: Severity::High,
        confidence: Confidence::Verified,
        benign: &[
            "access(2) checks and best-effort operations (chown, setgroups) are expected to fail for unprivileged users.",
            "Programs try a writable open first and retry read-only.",
        ],
        limitations: &[
            "The trace does not show file modes, owners, ACLs, capabilities or LSM (SELinux/AppArmor) decisions that caused the denial.",
            COMMON_TRACE_LIMITS,
        ],
        next_steps: &[
            "Inspect the ownership and mode of the target (`ls -ld`, `namei -l`) and the user/groups the process ran as.",
            "Check LSM audit logs (SELinux/AppArmor) for a matching denial.",
        ],
        why: "A denied operation means the process could not do what it attempted; if the action was required, the workload fails.",
    },
    Spec {
        id: RF_D004,
        version: 2,
        title: "Shared library not found",
        kind: RuleKind::Diagnostic,
        category: RuleCategory::MissingDependency,
        prerequisites: &[
            "op:probe (failed open/stat of a library path)",
            "op:map_library",
        ],
        outcome_requirements: &[
            "every search location for a library file name failed in one process and no later successful load of that file name followed",
            "negative control: a later successful load of the same file name in the same process (a satisfied loader search) produces no finding; the name in the path argument and the kernel-resolved -y name both count (a load through a symbolic link)",
            "severity: high as a root cause; low otherwise (optional plugins and dlopen() probes)",
        ],
        severity: Severity::High,
        confidence: Confidence::Verified,
        benign: &[
            "The dynamic loader and dlopen() try several directories; failed steps before a successful load are normal.",
            "Programs probe optional plugins or accelerated libraries and continue without them.",
        ],
        limitations: &[
            "Libraries resolved without a visible open (already mapped, statically linked) are not seen.",
            COMMON_TRACE_LIMITS,
        ],
        next_steps: &[
            "Check `ldd <program>` and the package that provides the library; verify LD_LIBRARY_PATH and /etc/ld.so.conf.d in the traced environment.",
        ],
        why: "A shared library the program needs cannot be loaded; the dynamic loader aborts the program at startup or the feature using it fails.",
    },
    Spec {
        id: RF_D005,
        version: 2,
        title: "Connection failed or outcome unknown",
        kind: RuleKind::Diagnostic,
        category: RuleCategory::Connection,
        prerequisites: &[
            "op:connect",
            "op:sock_opt_result (getsockopt SO_ERROR resolution)",
        ],
        outcome_requirements: &[
            "connect outcome failed (errno recorded, or SO_ERROR resolved a pending connect): failure finding",
            "connect outcome pending (EINPROGRESS) never resolved, attempted or unknown: finding with outcome unknown and confidence unknown, never reported as success or failure",
            "negative control: a later successful connect to the same endpoint in the same process produces no failure finding",
            "negative control: a connect that returns EISCONN is never reported; it shows only that its socket is already connected, not to which address, so it never counts as a connection to the address it names; the pending non-blocking connect on the same descriptor that it shows established (the runtime resolves it as completed) is a success and never reported",
            "address fallback: a failure followed by an established connection to another address of the same host on the same port in the same process (IPv6 then IPv4 loopback, or one IPv4 address in IPv4 and IPv4-mapped IPv6 form) is an info observation (confidence derived) and no root-cause candidate",
            "possible fallback: a failure followed by an established connection to an address of another host on the same port is kept as an info observation that cites it and says it may be a fallback or an unrelated connection; it is a weak root-cause candidate",
            "a failed connect to a well-known optional local service (the name-service cache socket /var/run/nscd/socket or /run/nscd/socket) is an info observation and a root-cause candidate of the lowest tier",
            "severity: high as a root cause (low when the candidate is an optional service); medium for a failure in a process that terminated abnormally or whose termination was not observed; low otherwise and for unresolved attempts; info for address fallbacks and optional services",
        ],
        severity: Severity::High,
        confidence: Confidence::Verified,
        benign: &[
            "Clients try several addresses (IPv6 then IPv4, several servers) and use the first that answers.",
            "C libraries probe local daemons (for example a name-service cache socket) that are often not running.",
        ],
        limitations: &[
            "A non-blocking connect is resolved only by a later getsockopt(SO_ERROR) on the same descriptor (a 0 counts only after the descriptor was shown writable or connected), or shown established by a later connect on it that returns EISCONN; poll/select readiness or data transfer alone is not treated as proof.",
            "Which host name an address was resolved from is not recorded, so a fallback to another host is matched by port only and stated only as possible.",
            "Firewall decisions, routing and the remote service state are not visible.",
        ],
        next_steps: &[
            "Check that the service is listening at the endpoint (`ss -ltnp`, `ss -lxp`) and reachable from the traced host.",
        ],
        why: "A connection the program needs was refused, timed out or could not be established; dependent features fail or the program exits.",
    },
    Spec {
        id: RF_D006,
        version: 2,
        title: "Abnormal termination",
        kind: RuleKind::Diagnostic,
        category: RuleCategory::Termination,
        prerequisites: &["doc:processes[].exit", "op:exit", "op:killed"],
        outcome_requirements: &[
            "exit record with a non-zero status, or killed by a signal",
            "not reported separately when the termination is grouped as a symptom under a root-cause finding (RF-D001..RF-D005, RF-D008) or under RF-D007",
            "when another process is recorded sending the terminating signal (a completed kill, tkill, tgkill, rt_sigqueueinfo, rt_tgsigqueueinfo or pidfd_send_signal with that signal aimed at this instance: its PID or task ID from the spawn that returned it to its termination, or a process group it belonged to by the recorded setsid/setpgid calls and spawns; or a delivery record with a user si_code naming another si_pid), the finding names the sender (confidence derived) and no failure is stated as the root cause",
            "a call counts only after the delivery of the same signal before the last one (an earlier, handled delivery consumed it), and only when the last delivery record with a user si_code names the caller's PID; otherwise that record names the sender",
            "a kernel fault (a fault signal SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGSYS or SIGTRAP with no recorded sender, or a delivery record with a fault si_code SEGV_*, BUS_*, ILL_*, FPE_*, TRAP_*, SYS_*) is stated; it limits any root cause of the termination to a hypothesis",
            "another signal whose delivery record has a kernel si_code (SI_KERNEL, ...) or SI_TIMER is stated as sent by the kernel (a terminal's interrupt or quit key, a hangup, a timer, a resource limit), never as a fault; it limits any root cause of the termination to a hypothesis",
            "severity: high for the capture's root processes, crash signals (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGSYS, SIGTRAP) and core dumps; medium otherwise",
        ],
        severity: Severity::High,
        confidence: Confidence::Verified,
        benign: &[
            "Many tools use non-zero statuses for ordinary results (grep returns 1 when nothing matched; test returns 1 for false).",
            "Processes stopped deliberately (SIGTERM/SIGKILL from a supervisor or timeout) terminate by signal.",
        ],
        limitations: &[
            "A process without an exit record is not reported here (see RF-D009).",
            COMMON_TRACE_LIMITS,
        ],
        next_steps: &[
            "Read the program's stderr or logs from the same run; the trace records only the length of what was written.",
        ],
        why: "The process did not finish successfully; callers and supervisors treat this as a failure.",
    },
    Spec {
        id: RF_D007,
        version: 2,
        title: "Child process failed to initialize",
        kind: RuleKind::Diagnostic,
        category: RuleCategory::ChildInitialization,
        prerequisites: &[
            "doc:processes[].parent (direct spawn link)",
            "op:exec",
            "op:exit",
            "op:killed",
        ],
        outcome_requirements: &[
            "a child spawned by an observed clone/fork terminated abnormally and either every exec attempt failed, or it did no work (anything beyond library loads/probes, reads of its own loading and runtime data such as libraries, loader files, locale data, /sys, its own and system-wide /proc files, /dev/null, /dev/zero, /dev/full, /dev/random and /dev/urandom, and stderr writes) within 256 operations, either without ever exec'ing or after its last successful exec; reads of other processes' /proc entries, of descriptors (/dev/stdin, /dev/fd/*, /proc/*/fd/*), terminals and /dev/shm files are work",
            "a classification after a successful exec is derived (confidence derived); the others are verified",
            "negative control: a child that exits with status 0, or that did work (reads of input files, writes other than to stderr, spawns, connects, transfers, file changes) before failing; such terminations are RF-D006",
            "negative control: a child killed by a signal that another process is recorded sending (for example its parent stopping it); RF-D006 reports it and names the sender",
            "negative control: a child whose own records may be among the records the evidence attributes to the previous instance of its PID (importer note ambiguous_pid_reuse); RF-D006 reports its termination",
        ],
        severity: Severity::Medium,
        confidence: Confidence::Verified,
        benign: &[
            "Some programs fork helpers that exit non-zero to report an ordinary condition.",
            "Pre-exec children of shells exit non-zero when a builtin fails.",
        ],
        limitations: &[
            "The parent may or may not depend on the child's result; the trace does not say.",
            COMMON_TRACE_LIMITS,
        ],
        next_steps: &[
            "Run the child's command line by hand in the same environment, or check the parent's handling of the child's status.",
        ],
        why: "A helper process the parent started never reached normal operation; if the parent depends on its result, the parent's dependent work fails or is skipped.",
    },
    Spec {
        id: RF_D008,
        version: 2,
        title: "Resource exhaustion",
        kind: RuleKind::Diagnostic,
        category: RuleCategory::Resource,
        prerequisites: &[
            "syscall:* with errno EMFILE, ENFILE, ENOMEM, ENOSPC or EDQUOT",
            "syscall:clone, clone3, fork, vfork with EAGAIN",
        ],
        outcome_requirements: &[
            "outcome failed with one of the listed errnos; failures of the same call and errno in one process form one finding",
            "root-cause language only when the same process later terminates abnormally, no other process is recorded sending the signal that ended it, and this failure is the selected primary candidate",
        ],
        severity: Severity::High,
        confidence: Confidence::Verified,
        benign: &[
            "Programs sometimes probe limits deliberately (allocating until ENOMEM, opening until EMFILE).",
        ],
        limitations: &[
            "The limit that was hit (ulimit, cgroup, quota, disk) is not recorded in the trace.",
            COMMON_TRACE_LIMITS,
        ],
        next_steps: &[
            "Check `ulimit -a`, cgroup limits, free disk space and quotas (`df -h`, `quota`) for the traced user.",
        ],
        why: "The kernel refused an operation because a resource limit was reached; failures of this kind usually cascade into errors elsewhere.",
    },
    Spec {
        id: RF_D009,
        version: 2,
        title: "Incomplete evidence",
        kind: RuleKind::Diagnostic,
        category: RuleCategory::EvidenceCoverage,
        prerequisites: &[
            "doc:capture.completeness",
            "doc:accounting",
            "runtime:truncated",
        ],
        outcome_requirements: &[
            "capture or parse completeness is not complete, a completeness reason is present, input or events were dropped, the runtime reconstruction hit a bound, or records are ambiguous after PID reuse",
            "cites partial events, the last event of each process without an exit record, and records with the importer note ambiguous_pid_reuse (named in the statement); every finding treats those records as unattributed: they describe the process as 'pid N (pA or pB, image unknown: ...)', and an exec among them is not part of either instance's image",
            "marks other findings coverage_limited: all of them when input was truncated, dropped or malformed or the runtime was bounded; otherwise those about a process without an exit record, citing a partial event, or about a process whose records may be among the previous instance's ambiguous records",
            "severity: medium when input was truncated, events were dropped, the runtime was bounded, the capture is partial or records are ambiguous after PID reuse; low otherwise",
        ],
        severity: Severity::Medium,
        confidence: Confidence::Verified,
        benign: &["Long-running daemons traced for a limited time never exit inside the capture."],
        limitations: &[
            "Absence of an event in an incomplete capture is not evidence that it did not happen.",
        ],
        next_steps: &[
            "Re-capture with higher limits or for the full lifetime of the workload; check `runfoil verify` coverage output.",
        ],
        why: "Conclusions that rely on the absence of later events (fallbacks, terminations, connection results) are weaker when the capture is incomplete.",
    },
    Spec {
        id: RF_B001,
        version: 1,
        title: "Execution from a temporary directory",
        kind: RuleKind::Behavioral,
        category: RuleCategory::Execution,
        prerequisites: &["op:exec"],
        outcome_requirements: &[
            "exec outcome completed with a program path under /tmp, /var/tmp or /dev/shm",
            "negative control: failed or unfinished execs (RF-D001 reports failures) and programs elsewhere",
        ],
        severity: Severity::Medium,
        confidence: Confidence::Verified,
        benign: &[
            "Build systems, test runners, installers and self-extracting packages run programs from temporary directories.",
        ],
        limitations: &[
            "Interpreted scripts executed as `interpreter /tmp/script` show the interpreter, not the script, as the program.",
            "Paths relative to an unknown working directory cannot be classified.",
        ],
        next_steps: &[
            "Identify what wrote the program (look for creating or writing events on the same path) and verify its origin.",
        ],
        why: "World-writable temporary directories are a common staging location for downloaded or dropped programs.",
    },
    Spec {
        id: RF_B002,
        version: 2,
        title: "Sensitive file access",
        kind: RuleKind::Behavioral,
        category: RuleCategory::SensitiveAccess,
        prerequisites: &[
            "op:open_read",
            "op:open_write_capable",
            "op:create_or_truncate",
            "op:create_new",
            "op:read",
            "op:probe",
            "syscall:sendfile",
            "syscall:copy_file_range",
            "syscall:splice",
            "syscall:tee",
            "syscall:ioctl",
        ],
        outcome_requirements: &[
            "path is a credential or policy file (password hashes, sudo policy, SSH private keys, cloud/cluster/registry credentials, GnuPG private keys, .netrc/.pgpass/.git-credentials), or a file whose recorded absolute path argument is one while the kernel resolved it elsewhere (an open under chroot: confidence at most derived, the argument shown as 'path argument')",
            "levels kept distinct: probe (stat/access; info), attempted open (failed or unfinished; low), succeeded open (medium), confirmed read with positive bytes on a descriptor resolved to the path (high)",
            "a completed sendfile, sendfile64, copy_file_range, splice or tee with a positive count whose source descriptor resolves to the path is a confirmed read of that many bytes, with the confidence of a read through a descriptor",
            "a completed reflink clone ioctl (FICLONE, FICLONERANGE, BTRFS_IOC_CLONE, BTRFS_IOC_CLONE_RANGE) whose source descriptor resolves to the path is a confirmed read of unknown size",
        ],
        severity: Severity::High,
        confidence: Confidence::Verified,
        benign: &[
            "Authentication programs (login, sudo, su, sshd, passwd, PAM helpers) read password hashes and policy.",
            "SSH clients read their own keys; cloud and cluster CLIs read their own credential files.",
            "Backup and configuration management tools read whole directories.",
        ],
        limitations: &[
            "Contents are not recorded; a read shows that bytes were transferred, not what they were used for.",
            "Memory-mapped reads are not counted as confirmed reads.",
        ],
        next_steps: &[
            "Confirm that the accessing program is expected to use this file; review the process chain (`runfoil graph`).",
        ],
        why: "These files hold credentials or access policy; unexpected access can indicate credential theft or privilege escalation attempts.",
    },
    Spec {
        id: RF_B003,
        version: 2,
        title: "Configuration modification",
        kind: RuleKind::Behavioral,
        category: RuleCategory::ConfigurationChange,
        prerequisites: &[
            "op:write",
            "op:rename",
            "op:truncate",
            "op:unlink",
            "op:chmod",
            "op:chown",
            "op:open_read",
            "op:open_write_capable",
            "op:create_or_truncate",
            "syscall:creat",
            "syscall:ioctl",
        ],
        outcome_requirements: &[
            "path is configuration-like: under /etc/, *.conf, *.cfg, *.ini, *.toml, *.yaml, *.yml, or *.json below a configuration directory",
            "confirmed modification only: a completed write with positive bytes on a descriptor resolved to the path, rename onto the path, truncate, unlink, chmod or chown (low, since programs routinely rewrite their own configuration; high for authentication, privilege, scheduling, name-resolution and loader configuration)",
            "also confirmed, at confidence at most derived: a completed open with O_TRUNC and without O_CREAT, O_PATH or O_TMPFILE, in any access mode ('O_TRUNC truncation': it succeeds only on an existing file, and Linux truncates a regular file); a completed creating open with O_TRUNC (creat, or O_CREAT without O_EXCL) of a path the trace shows existing just before it; a completed reflink clone ioctl (FICLONE, FICLONERANGE, BTRFS_IOC_CLONE, BTRFS_IOC_CLONE_RANGE) into a descriptor resolved to the path ('reflink clone of unknown size'), whether or not its source resolved",
            "confidence: the weakest of the recorded changes (write, truncate, rename onto, unlink, chmod, chown); when there is none, the weakest of the O_TRUNC truncations and clones, at most derived",
            "a write-capable open alone is reported as 'write-capable open (no write observed)' with info severity; a creating open with O_TRUNC of a path the trace does not show existing before it is reported as 'created or truncated (unknown which)' with info severity, never as 'not a modification'",
            "negative control: failed or unfinished calls (a failed clone, a failed open), a zero-byte write, an open with O_PATH or O_TMPFILE, and a creating open without O_TRUNC",
        ],
        severity: Severity::High,
        confidence: Confidence::Verified,
        benign: &[
            "Package managers, configuration management and the program's own settings writer change configuration.",
            "Editors and atomic writers create a temporary file and rename it onto the target.",
        ],
        limitations: &[
            "Writes through descriptors whose path cannot be resolved, memory-mapped writes and changes made by other processes are not seen.",
            "Content changes are not recorded (payloads are redacted).",
            "The file type is not recorded: O_TRUNC truncates only a regular file (not a FIFO or a device), so a truncation by an open is derived.",
            "A reflink clone returns no size: it may have cloned an empty range.",
            "Whether a creating open with O_TRUNC truncated an existing file is established only when the trace shows an earlier access to the path.",
        ],
        next_steps: &[
            "Compare the file with its packaged or version-controlled state (`rpm -V`, `debsums`, `git diff`).",
        ],
        why: "Configuration changes alter future behavior of the program or the host and can persist beyond this run.",
    },
    Spec {
        id: RF_B004,
        version: 2,
        title: "New file created",
        kind: RuleKind::Behavioral,
        category: RuleCategory::FileCreation,
        prerequisites: &["op:create_new", "op:mkdir", "op:link", "op:rename"],
        outcome_requirements: &[
            "established creation only (confidence from the path relation): O_CREAT|O_EXCL success, mknod, mkdir, link/symlink new name, rename onto a path (always for RENAME_NOREPLACE)",
            "negative control: creat or O_CREAT without O_EXCL is not reported, because the file may have existed and been truncated (the graph shows it as created_or_truncated); failed or unfinished creations",
            "negative control: a plain rename onto a path the trace shows existing just before (an earlier completed access not undone by an unlink, rmdir, rename away or failed lookup) replaces a file and is not reported; nor is RENAME_EXCHANGE",
        ],
        severity: Severity::Info,
        confidence: Confidence::Verified,
        benign: &["Programs create logs, caches, lock files and outputs as part of normal work."],
        limitations: &[
            "Whether an O_CREAT open without O_EXCL created a file cannot be told from the call alone, so such files are not reported.",
            "A plain rename onto a path the trace never accessed before is reported, although it may have replaced a file that existed before the capture.",
        ],
        next_steps: &["Check that the created path is an expected output of the program."],
        why: "New files are the durable artifacts of a run and show where a program writes.",
    },
    Spec {
        id: RF_B005,
        version: 1,
        title: "Credential change",
        kind: RuleKind::Behavioral,
        category: RuleCategory::CredentialChange,
        prerequisites: &["op:set_credentials"],
        outcome_requirements: &[
            "set*uid/set*gid/setgroups/capset outcome completed",
            "severity: medium when a user or group ID 0 is set or capabilities are changed; low otherwise (privilege drops are the common case)",
            "negative control: failed attempts (RF-D003 reports EPERM) and unfinished calls",
        ],
        severity: Severity::Medium,
        confidence: Confidence::Verified,
        benign: &[
            "Daemons and setuid programs drop privileges after start-up.",
            "Login and service managers switch to the target user.",
        ],
        limitations: &[
            "The credentials before the call are not recorded, so a change to ID 0 may be a no-op for a process already running as root.",
        ],
        next_steps: &[
            "Check which user the process ran as before and after the change and whether the program is expected to switch.",
        ],
        why: "Credential changes alter what the process may access; gaining privileges is a key step of escalation.",
    },
    Spec {
        id: RF_B006,
        version: 1,
        title: "Writable and executable memory",
        kind: RuleKind::Behavioral,
        category: RuleCategory::MemoryProtection,
        prerequisites: &["op:map_exec_writable", "op:protect_exec_writable"],
        outcome_requirements: &[
            "mmap or mprotect with PROT_WRITE|PROT_EXEC outcome completed",
            "severity: medium when a file is mapped writable and executable; low for anonymous memory (JIT compilers)",
        ],
        severity: Severity::Medium,
        confidence: Confidence::Verified,
        benign: &[
            "JIT runtimes (Java, JavaScript engines, LuaJIT, .NET, regex JITs) and FFI trampolines (libffi) create writable and executable memory.",
        ],
        limitations: &[
            "Memory contents are not recorded; W^X transitions done in two steps (write, then mprotect to exec) are not reported.",
        ],
        next_steps: &[
            "Check whether the program embeds a JIT; otherwise inspect the process (`/proc/<pid>/maps`) in a reproduction.",
        ],
        why: "Memory that is both writable and executable allows code to be generated or injected at run time.",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_unique_sorted_and_well_formed() {
        let rules = catalog();
        assert_eq!(rules.len(), SPECS.len());
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        let sorted = {
            let mut s = ids.clone();
            s.sort_unstable();
            s
        };
        assert_eq!(ids, sorted);
        ids.dedup();
        assert_eq!(ids.len(), rules.len());
        for r in &rules {
            let ok = (r.id.starts_with("RF-D") && r.kind == RuleKind::Diagnostic)
                || (r.id.starts_with("RF-B") && r.kind == RuleKind::Behavioral);
            assert!(ok, "{}", r.id);
            assert_eq!(r.id.len(), 7);
            assert!(r.version >= 1);
            assert!(!r.prerequisites.is_empty());
            assert!(!r.outcome_requirements.is_empty());
            assert!(!r.benign_explanations.is_empty());
            assert!(!r.limitations.is_empty());
            assert!(!r.next_steps.is_empty());
            if r.kind == RuleKind::Behavioral {
                assert_eq!(r.category.rank_group(), 6);
            } else {
                assert!(r.category.rank_group() < 6);
            }
        }
    }

    #[test]
    fn lookup() {
        assert_eq!(rule(RF_D002).map(|r| r.version), Some(2));
        // RF-D009 2: records that are ambiguous after PID reuse are cited and named.
        assert_eq!(rule(RF_D009).map(|r| r.version), Some(2));
        assert!(rule("RF-X999").is_none());
        let doc = catalog_document();
        assert_eq!(doc.format, "runfoil-rules");
        assert_eq!(doc.format_version, 1);
    }

    #[test]
    fn no_attack_mappings() {
        let json = catalog_document().to_json().to_string();
        assert!(!json.contains("ATT&CK") && !json.contains("attack"));
    }
}
