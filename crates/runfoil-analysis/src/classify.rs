//! Lexical path classification used by the rules. Nothing here touches the filesystem; all
//! functions take already-normalized paths from the runtime layer.

use runfoil_core::Outcome;
use runfoil_runtime::{Op, OpKind, ResolvedPath, file_name};

/// Calls that copy data between two descriptors inside the kernel (`sendfile`,
/// `copy_file_range`, `splice`, `tee`). The runtime records the destination as the op's
/// `path` (or endpoint) and the source as `path2`; a completed call with a positive count is
/// a confirmed read of the source (RF-B002, the graph's `read` edge).
pub(crate) const TRANSFER_CALLS: [&str; 5] =
    ["sendfile", "sendfile64", "copy_file_range", "splice", "tee"];

/// `ioctl` requests that clone (reflink) the extents of a source file into the destination
/// (`ioctl(dst, FICLONE, src)`, `FICLONERANGE`, and the btrfs names of the same requests).
/// The runtime records them like a transfer (`path2` = source, no byte count: the call
/// returns 0 and the size is not recorded). `FIDEDUPERANGE` is not a clone of new data.
pub(crate) const CLONE_REQUESTS: [&str; 4] = [
    "FICLONE",
    "FICLONERANGE",
    "BTRFS_IOC_CLONE",
    "BTRFS_IOC_CLONE_RANGE",
];

/// True for an op the runtime derived from a reflink clone `ioctl` (its flags name one of
/// [`CLONE_REQUESTS`]), whatever its outcome and whether or not its descriptors resolved.
fn is_clone_request(op: &Op) -> bool {
    op.flags
        .iter()
        .any(|f| CLONE_REQUESTS.contains(&f.as_str()))
}

/// True for an op the runtime derived from a reflink clone `ioctl` whose source resolved
/// (see [`CLONE_REQUESTS`]): a read of `path2` of unknown size.
pub(crate) fn is_reflink_clone(op: &Op) -> bool {
    op.path2.is_some()
        && matches!(op.kind, OpKind::Write | OpKind::Send | OpKind::Other)
        && is_clone_request(op)
}

/// The destination file of a completed reflink clone `ioctl` (see [`CLONE_REQUESTS`]) whose
/// destination descriptor resolved to a path (the runtime records it as a `Write` without a
/// byte count, and the graph draws a `wrote` edge for it): the clone replaced that file's
/// data in the cloned range, whose size is not recorded. The source need not have resolved.
pub(crate) fn clone_destination(op: &Op) -> Option<&ResolvedPath> {
    let done = op.kind == OpKind::Write && op.outcome == Outcome::Completed;
    if done && is_clone_request(op) {
        op.path.as_ref()
    } else {
        None
    }
}

/// True for a completed open of an existing file that `O_TRUNC` truncated to length 0: an
/// open, `openat` or `openat2` whose flags include `O_TRUNC` (with any access mode: Linux
/// truncates on `O_RDONLY|O_TRUNC` too) and not `O_CREAT`, so that it succeeds only on an
/// existing file. `O_PATH` (which ignores `O_TRUNC`) and `O_TMPFILE` (an unnamed new file)
/// are excluded. The kernel truncates only a regular file (it ignores `O_TRUNC` on a FIFO or
/// a device), and the trace does not record the file type, so the truncation is derived,
/// not recorded. A creating open with `O_TRUNC` (see [`is_create_truncate_open`]) truncates
/// only a file that existed before it.
pub(crate) fn is_truncating_open(op: &Op) -> bool {
    let has = |name: &str| op.flags.iter().any(|f| f == name);
    op.outcome == Outcome::Completed
        && matches!(
            op.kind,
            OpKind::OpenRead | OpKind::OpenWriteCapable | OpKind::MapLibrary
        )
        && has("O_TRUNC")
        && !has("O_CREAT")
        && !has("O_PATH")
        && !has("O_TMPFILE")
}

/// True for a completed creating open with `O_TRUNC` but without `O_EXCL` (`creat`, whose
/// event `name` is given, is `O_CREAT|O_WRONLY|O_TRUNC`): it either created the file or
/// truncated an existing one, and the call alone does not show which.
pub(crate) fn is_create_truncate_open(op: &Op, name: &str) -> bool {
    op.outcome == Outcome::Completed
        && op.kind == OpKind::CreateOrTruncate
        && (name == "creat" || op.flags.iter().any(|f| f == "O_TRUNC"))
}

/// Temporary directories whose executables RF-B001 reports.
pub(crate) const TEMP_DIRS: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];

/// The temporary directory `path` lies under, if any.
pub(crate) fn temp_dir(path: &str) -> Option<&'static str> {
    TEMP_DIRS.into_iter().find(|d| {
        path.strip_prefix(d)
            .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
    })
}

/// Sensitive file category of `path` (RF-B002), if any.
pub(crate) fn sensitive_category(path: &str) -> Option<&'static str> {
    match path {
        "/etc/shadow"
        | "/etc/shadow-"
        | "/etc/gshadow"
        | "/etc/gshadow-"
        | "/etc/security/opasswd" => return Some("password hashes"),
        "/etc/sudoers" => return Some("sudo policy"),
        _ => {}
    }
    if path
        .strip_prefix("/etc/sudoers.d/")
        .is_some_and(|rest| !rest.is_empty())
    {
        return Some("sudo policy");
    }
    if let Some(name) = path.strip_prefix("/etc/ssh/")
        && name.starts_with("ssh_host_")
        && name.ends_with("_key")
        && !name.contains('/')
    {
        return Some("SSH host private key");
    }
    let mut parts = path.rsplit('/');
    let last = parts.next().unwrap_or("");
    let parent = parts.next().unwrap_or("");
    match (parent, last) {
        (".ssh", name) if name.starts_with("id_") && !name.ends_with(".pub") => {
            Some("SSH private key")
        }
        (".aws", "credentials") => Some("cloud credentials"),
        (".kube", "config") => Some("cluster credentials"),
        (".docker", "config.json") => Some("registry credentials"),
        ("private-keys-v1.d", name) if !name.is_empty() => Some("GnuPG private key"),
        (_, ".netrc" | ".pgpass" | ".git-credentials") => Some("stored credentials"),
        _ => None,
    }
}

/// File-name suffixes that mark configuration files (compared case-insensitively).
const CONFIG_SUFFIXES: [&str; 6] = [".conf", ".cfg", ".ini", ".toml", ".yaml", ".yml"];

/// Directory names under which `*.json` files count as configuration.
const CONFIG_DIRS: [&str; 6] = [".config", "config", "configs", "conf", "etc", "settings"];

/// True when `path` looks like a configuration file (RF-B003): anything under `/etc/`,
/// `*.conf`, `*.cfg`, `*.ini`, `*.toml`, `*.yaml`, `*.yml`, or `*.json` below a
/// configuration directory (`.config`, `config`, `configs`, `conf`, `etc`, `settings`).
pub(crate) fn is_config_like(path: &str) -> bool {
    if path.strip_prefix("/etc/").is_some_and(|r| !r.is_empty()) {
        return true;
    }
    let name = file_name(path).to_ascii_lowercase();
    if CONFIG_SUFFIXES
        .iter()
        .any(|s| name.len() > s.len() && name.ends_with(s))
    {
        return true;
    }
    if name.len() > ".json".len() && name.ends_with(".json") {
        return path
            .rsplit('/')
            .skip(1)
            .any(|c| CONFIG_DIRS.contains(&c.to_ascii_lowercase().as_str()));
    }
    false
}

/// Paths the dynamic loader probes on every program start (`/etc/ld.so.preload`) or while
/// walking its hardware-capability search directories (`.../glibc-hwcaps/...`). Their
/// absence is normal and never a missing-file finding.
pub(crate) fn is_loader_internal(path: &str) -> bool {
    path == "/etc/ld.so.preload"
        || path.contains("/glibc-hwcaps/")
        || path.ends_with("/glibc-hwcaps")
}

/// Maximum dot-separated prefixes examined by [`related_names`].
pub(crate) const MAX_NAME_DOTS: usize = 16;

/// File names related to `name` as fallback variants, other than `name` itself: its
/// prefixes that end before a `.` and still keep an extension (`app.conf` for
/// `app.conf.default`, `.app.local` for `.app.local.conf`), at most [`MAX_NAME_DOTS`]. The
/// extension-less stem (`app` for `app.conf`, `.app` for `.app.conf`) is never related: a
/// directory or program named after the stem is not a variant of the file. Names that extend
/// `name` (`app.conf.default` for `app.conf`) are found by a range query on `<name>.`.
pub(crate) fn related_names(name: &str) -> impl Iterator<Item = &str> {
    name.char_indices()
        .filter(|&(i, c)| c == '.' && i > 0)
        .skip(1)
        .take(MAX_NAME_DOTS)
        .filter_map(move |(i, _)| name.get(..i))
}

/// True when file name `name` has an extension: a `.` after its first character
/// (`app.conf`, `.app.conf`; not `app` or the dotfile `.app`). Only such a name has related
/// names that extend it (`app.conf.default`); the stem `app` is never related to `app.conf`,
/// in either direction.
pub(crate) fn has_extension(name: &str) -> bool {
    name.char_indices().any(|(i, c)| c == '.' && i > 0)
}

/// Well-known optional runtime lookups that fail on most hosts and that the program
/// survives: a short reason when `path` is one (RF-D002 treats such a failure as an optional
/// probe, a weak root-cause candidate of the lowest tier). The list is deliberately small;
/// each entry is documented in `docs/DETECTION_ENGINE.md`.
pub(crate) fn optional_file(path: &str) -> Option<&'static str> {
    let name = file_name(path);
    if path.contains("/LC_MESSAGES/") && name.ends_with(".mo") {
        return Some(
            "a gettext message catalog; without it the program prints untranslated messages",
        );
    }
    if LOCALE_ROOTS.iter().any(|r| path.starts_with(r)) {
        return Some("locale data; without it the C library falls back to the C locale");
    }
    if path.contains("/gconv/") && name.starts_with("gconv-modules") {
        return Some(
            "the iconv module list; the C library reads the plain list when the cache is absent",
        );
    }
    match name {
        "pyvenv.cfg" => Some(
            "the CPython virtual-environment marker, looked up at every start and absent outside virtual environments",
        ),
        "pybuilddir.txt" => Some(
            "the CPython build-directory marker, present only when running from a source build",
        ),
        _ if is_python_zip(name) => Some(
            "the CPython standard-library zip archive, on the default module path but absent from most installations",
        ),
        _ => None,
    }
}

/// Locale data directories (catalogs, `locale-archive`, `locale.alias`, per-locale data).
const LOCALE_ROOTS: [&str; 5] = [
    "/usr/lib/locale/",
    "/usr/lib64/locale/",
    "/usr/share/locale/",
    "/usr/share/locale-langpack/",
    "/usr/local/share/locale/",
];

/// `python<digits>.zip` (`python311.zip`).
fn is_python_zip(name: &str) -> bool {
    name.strip_prefix("python")
        .and_then(|r| r.strip_suffix(".zip"))
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Well-known optional local service sockets (endpoint keys) that most hosts do not run and
/// that clients fall back from: a short reason when `key` is one (RF-D005 treats a failed
/// connect to it as an optional probe).
pub(crate) fn optional_endpoint(key: &str) -> Option<&'static str> {
    match key {
        "unix:/var/run/nscd/socket" | "unix:/run/nscd/socket" => Some(
            "the name-service cache daemon socket; the C library tries it first and falls back to its other name sources when the daemon is not running",
        ),
        _ => None,
    }
}

/// True for a read of `path` that is part of loading or initializing a program rather than
/// work on its input (RF-D007): shared libraries, the loader's own files, locale and other
/// optional runtime data, `/sys`, the process's own `/proc` entries and system-wide `/proc`
/// files (`/proc/self/maps`, `/proc/<own task ID>/...`, `/proc/meminfo`), and the device
/// files that only supply bytes ([`RUNTIME_DEVICES`]). Other processes' `/proc/<pid>/`
/// entries (`pgrep` scanning them), descriptors (`/proc/*/fd/`, `/dev/fd/`, `/dev/stdin`),
/// terminals and `/dev/shm` files are input, not runtime data. `own` lists the process's task
/// IDs.
pub(crate) fn is_loading_read(path: &str, own: &[u32]) -> bool {
    if let Some(rest) = path.strip_prefix("/proc/") {
        let (head, tail) = rest.split_once('/').unwrap_or((rest, ""));
        if tail == "fd" || tail.starts_with("fd/") {
            return false; // a descriptor: whatever it is connected to
        }
        return match head.parse::<u32>() {
            Ok(pid) => own.contains(&pid),
            Err(_) => true, // self, thread-self and system-wide files
        };
    }
    runfoil_runtime::is_library_path(path)
        || is_loader_internal(path)
        || path == "/etc/ld.so.cache"
        || optional_file(path).is_some()
        || path.starts_with("/sys/")
        || RUNTIME_DEVICES.contains(&path)
}

/// Device files a program reads only for bytes it needs to run (randomness, zeros), never as
/// its input.
const RUNTIME_DEVICES: [&str; 5] = [
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
];

/// Configuration whose modification changes authentication, privilege, scheduling, name
/// resolution or the dynamic loader for the whole host (raises RF-B003 to high).
pub(crate) fn is_critical_config(path: &str) -> bool {
    matches!(
        path,
        "/etc/passwd"
            | "/etc/shadow"
            | "/etc/group"
            | "/etc/gshadow"
            | "/etc/sudoers"
            | "/etc/ld.so.preload"
            | "/etc/ld.so.conf"
            | "/etc/crontab"
            | "/etc/hosts"
            | "/etc/environment"
            | "/etc/ssh/sshd_config"
    ) || [
        "/etc/sudoers.d/",
        "/etc/cron.",
        "/etc/pam.d/",
        "/etc/systemd/",
        "/etc/profile.d/",
        "/etc/ssh/sshd_config.d/",
        "/etc/ld.so.conf.d/",
    ]
    .iter()
    .any(|p| path.starts_with(p))
}

/// Signals whose delivery usually indicates a crash rather than a deliberate stop.
pub(crate) fn is_crash_signal(sig: &str) -> bool {
    matches!(
        sig,
        "SIGSEGV" | "SIGBUS" | "SIGILL" | "SIGFPE" | "SIGABRT" | "SIGSYS" | "SIGTRAP"
    )
}

/// Conventional meaning of an exit status, when one is widely used. This is a hint for the
/// reader, never evidence: programs are free to use any status.
pub(crate) fn exit_status_convention(code: i32) -> Option<&'static str> {
    Some(match code {
        2 => "often used for command-line usage errors",
        64 => "EX_USAGE in sysexits.h (command-line usage error)",
        65 => "EX_DATAERR in sysexits.h (data format error)",
        66 => "EX_NOINPUT in sysexits.h (cannot open input)",
        69 => "EX_UNAVAILABLE in sysexits.h (service unavailable)",
        70 => "EX_SOFTWARE in sysexits.h (internal software error)",
        71 => "EX_OSERR in sysexits.h (system error)",
        72 => "EX_OSFILE in sysexits.h (critical OS file missing)",
        73 => "EX_CANTCREAT in sysexits.h (cannot create output file)",
        74 => "EX_IOERR in sysexits.h (input/output error)",
        75 => "EX_TEMPFAIL in sysexits.h (temporary failure)",
        76 => "EX_PROTOCOL in sysexits.h (remote protocol error)",
        77 => "EX_NOPERM in sysexits.h (permission denied)",
        78 => "EX_CONFIG in sysexits.h (configuration error)",
        126 => "shell convention: command found but not executable",
        127 => "shell convention: command not found",
        c if (129..=192).contains(&c) => "shell convention: 128 + signal number",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loader_internal_paths() {
        assert!(is_loader_internal("/etc/ld.so.preload"));
        assert!(is_loader_internal("/usr/lib/app/glibc-hwcaps/x86-64-v3"));
        assert!(is_loader_internal("/usr/lib/glibc-hwcaps"));
        assert!(!is_loader_internal("/etc/ld.so.preload.d/x"));
        assert!(!is_loader_internal("/etc/app.conf"));
    }

    #[test]
    fn related_name_prefixes_keep_an_extension() {
        let v: Vec<&str> = related_names("app.conf.default").collect();
        assert_eq!(v, vec!["app.conf"], "the stem 'app' is not related");
        let v: Vec<&str> = related_names(".app.local.conf").collect();
        assert_eq!(
            v,
            vec![".app.local"],
            "the dotfile stem '.app' is not related"
        );
        assert_eq!(related_names("notewell.conf").count(), 0);
        assert_eq!(related_names("plain").count(), 0);
        assert!(has_extension("app.conf") && has_extension(".app.conf"));
        assert!(!has_extension("app") && !has_extension(".app"));
        let many = "a.".repeat(100);
        assert_eq!(related_names(&many).count(), MAX_NAME_DOTS);
    }

    #[test]
    fn optional_runtime_lookups() {
        for p in [
            "/usr/share/locale/en_US.UTF-8/LC_MESSAGES/coreutils.mo",
            "/usr/local/share/locale/de/LC_MESSAGES/app.mo",
            "/usr/lib/locale/locale-archive",
            "/usr/lib/locale/C.UTF-8/LC_CTYPE",
            "/usr/share/locale/locale.alias",
            "/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache",
            "/usr/bin/pyvenv.cfg",
            "/usr/pyvenv.cfg",
            "/usr/lib/python3.11/pybuilddir.txt",
            "/usr/lib/python311.zip",
        ] {
            assert!(optional_file(p).is_some(), "{p}");
        }
        for p in [
            "/etc/app/app.conf",
            "/srv/LC_MESSAGES/app.conf",
            "/usr/lib/python3.zip.bak",
            "/usr/lib/pythonX.zip",
            "/usr/lib/python.zip",
            "/etc/locale.conf",
        ] {
            assert!(optional_file(p).is_none(), "{p}");
        }
        assert!(optional_endpoint("unix:/var/run/nscd/socket").is_some());
        assert!(optional_endpoint("unix:/run/nscd/socket").is_some());
        assert!(optional_endpoint("unix:/run/app.sock").is_none());
        assert!(optional_endpoint("inet:127.0.0.1:53").is_none());
    }

    #[test]
    fn loading_reads() {
        let own = [900, 901];
        assert!(is_loading_read("/usr/lib/x86_64-linux-gnu/libc.so.6", &own));
        assert!(is_loading_read("/etc/ld.so.cache", &own));
        assert!(is_loading_read("/proc/self/maps", &own));
        assert!(is_loading_read("/proc/901/status", &own));
        assert!(is_loading_read("/proc/meminfo", &own));
        assert!(is_loading_read("/proc/sys/kernel/osrelease", &own));
        assert!(is_loading_read("/sys/devices/system/cpu/online", &own));
        assert!(is_loading_read("/dev/urandom", &own));
        assert!(is_loading_read("/usr/lib/locale/locale-archive", &own));
        assert!(!is_loading_read("/etc/passwd", &own));
        assert!(!is_loading_read("/srv/input.txt", &own));
        // Input, not runtime data: other processes' /proc entries, descriptors, terminals
        // and shared-memory files.
        assert!(!is_loading_read("/proc/1/stat", &own));
        assert!(!is_loading_read("/proc/self/fd/0", &own));
        assert!(!is_loading_read("/proc/900/fd/3", &own));
        assert!(!is_loading_read("/dev/stdin", &own));
        assert!(!is_loading_read("/dev/fd/0", &own));
        assert!(!is_loading_read("/dev/pts/0", &own));
        assert!(!is_loading_read("/dev/shm/users", &own));
    }

    #[test]
    fn temp_paths() {
        assert_eq!(temp_dir("/tmp/x"), Some("/tmp"));
        assert_eq!(temp_dir("/var/tmp/a/b"), Some("/var/tmp"));
        assert_eq!(temp_dir("/dev/shm/x"), Some("/dev/shm"));
        assert_eq!(temp_dir("/tmpfoo/x"), None);
        assert_eq!(temp_dir("/tmp"), None);
        assert_eq!(temp_dir("/usr/bin/tmp"), None);
    }

    #[test]
    fn sensitive_paths() {
        assert_eq!(sensitive_category("/etc/shadow"), Some("password hashes"));
        assert_eq!(
            sensitive_category("/etc/sudoers.d/90-x"),
            Some("sudo policy")
        );
        assert_eq!(sensitive_category("/etc/sudoers.d/"), None);
        assert_eq!(
            sensitive_category("/home/u/.ssh/id_ed25519"),
            Some("SSH private key")
        );
        assert_eq!(sensitive_category("/home/u/.ssh/id_ed25519.pub"), None);
        assert_eq!(
            sensitive_category("/root/.aws/credentials"),
            Some("cloud credentials")
        );
        assert_eq!(
            sensitive_category("/etc/ssh/ssh_host_rsa_key"),
            Some("SSH host private key")
        );
        assert_eq!(sensitive_category("/etc/ssh/ssh_host_rsa_key.pub"), None);
        assert_eq!(sensitive_category("/etc/passwd"), None);
        assert_eq!(sensitive_category(""), None);
    }

    #[test]
    fn config_paths() {
        assert!(is_config_like("/etc/hosts"));
        assert!(is_config_like("/opt/app/app.conf"));
        assert!(is_config_like("/srv/x/settings.YAML"));
        assert!(is_config_like("/home/u/.config/app/state.json"));
        assert!(!is_config_like("/var/lib/app/data.json"));
        assert!(!is_config_like("/var/lib/app/daily.db"));
        assert!(!is_config_like("/etc/"));
        assert!(!is_config_like("/x/.conf"));
        assert!(is_critical_config("/etc/cron.d/job"));
        assert!(!is_critical_config("/etc/app/app.conf"));
    }

    #[test]
    fn exit_conventions() {
        assert!(exit_status_convention(78).is_some());
        assert!(exit_status_convention(127).is_some());
        assert!(exit_status_convention(1).is_none());
        assert!(exit_status_convention(-1).is_none());
    }
}
