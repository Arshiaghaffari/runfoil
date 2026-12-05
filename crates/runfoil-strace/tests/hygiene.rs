//! Product code hygiene and realistic strace shapes.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::import;
use runfoil_core::model::{Arg, Outcome, ParseCompleteness, ParseQuality};

#[test]
fn product_code_has_no_fixture_specific_strings() {
    let dir = format!("{}/src", env!("CARGO_MANIFEST_DIR"));
    let forbidden = [
        "notewell",
        "RUNFOIL_DUMMY",
        "7f3a9c",
        "labels.json",
        ".strace\"",
        "quillbox",
    ];
    let mut checked = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for f in forbidden {
            assert!(!text.contains(f), "{} mentions {f}", path.display());
        }
        checked += 1;
    }
    assert!(checked >= 8);
}

#[test]
fn warning_codes_are_unique_and_fixed() {
    let codes = runfoil_strace::warning_codes();
    let mut sorted = codes.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), codes.len());
    for c in codes {
        let m = runfoil_strace::warning_message(c).unwrap();
        assert!(!m.contains('{') && !m.is_empty());
        assert!(c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    }
    assert_eq!(runfoil_strace::warning_message("nope"), None);
}

#[test]
fn realistic_shapes_parse_completely() {
    let text = concat!(
        "rt_sigaction(SIGINT, {sa_handler=0x55d0, sa_mask=[INT], sa_flags=SA_RESTORER|SA_RESTART, sa_restorer=0x7f3c}, NULL, 8) = 0\n",
        "ioctl(1, TCGETS, {B38400 opost isig icanon echo ...}) = 0\n",
        "prlimit64(0, RLIMIT_STACK, NULL, {rlim_cur=8192*1024, rlim_max=RLIM64_INFINITY}) = 0\n",
        "mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7f3c1a2b2000\n",
        "epoll_wait(4, [{events=EPOLLIN, data={u32=3, u64=3}}], 10, -1) = 1\n",
        "select(4, [3], [], NULL, {tv_sec=1, tv_usec=0}) = 1 (in [3], left {tv_sec=0, tv_usec=999})\n",
        "sendmsg(3, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base=\"hello\", iov_len=5}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, 0) = 5\n",
        "getsockopt(3, SOL_SOCKET, SO_ERROR, [0], [4]) = 0\n",
        "accept4(3, {sa_family=AF_INET, sin_port=htons(5555), sin_addr=inet_addr(\"10.0.0.2\")}, [16 => 16], SOCK_CLOEXEC) = 4<TCP:[10.0.0.1:80->10.0.0.2:5555]>\n",
        "connect(3, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, \"::1\", &sin6_addr), sin6_scope_id=0}, 28) = 0\n",
        "futex(0x7f, FUTEX_WAIT_BITSET_PRIVATE|FUTEX_CLOCK_REALTIME, 0, NULL, FUTEX_BITSET_MATCH_ANY) = -1 EAGAIN (Resource temporarily unavailable)\n",
        "getdents64(3, 0x55d0 /* 5 entries */, 32768) = 160\n",
        "uname({sysname=\"Linux\", nodename=\"box\", ...}) = 0\n",
        "arch_prctl(0x3001 /* ARCH_??? */, 0x7ffd) = -1 EINVAL (Invalid argument)\n",
        "ioctl(0, SNDCTL_TMR_TIMEBASE or TCGETS, 0x7ffd) = -1 ENOTTY (Inappropriate ioctl for device)\n",
        "statx(AT_FDCWD, \"/x\", AT_STATX_SYNC_AS_STAT, STATX_ALL, {stx_mask=STATX_BASIC_STATS|STATX_MNT_ID, stx_attributes=0, stx_mode=S_IFREG|0644, stx_size=10, ...}) = 0\n",
        "exit_group(0)                           = ?\n",
        "+++ exited with 0 +++\n",
    );
    let doc = import(text);
    assert_eq!(
        doc.capture.completeness.parse,
        ParseCompleteness::Complete,
        "{:?}",
        doc.warnings
    );
    assert!(doc.events.iter().all(|e| e.parse == ParseQuality::Complete));
    let accept = &doc.events[8];
    assert!(matches!(&accept.args[2], Arg::Array { v, .. } if matches!(v[0], Arg::InOut { .. })));
    assert_eq!(
        accept.ret.as_ref().unwrap().fd_path.as_deref(),
        Some("TCP:[10.0.0.1:80->10.0.0.2:5555]")
    );
    let sendmsg = &doc.events[6];
    assert!(sendmsg.redacted, "iov_base payload is redacted");
    assert!(!serde_json::to_string(sendmsg).unwrap().contains("hello"));
    assert_eq!(doc.events[10].outcome, Outcome::Failed);
    assert_eq!(doc.events[13].args[0], Arg::Hex { v: "0x3001".into() });
    assert_eq!(doc.events[16].outcome, Outcome::Attempted);
}
