//! Sockets, endpoints and pending-connect resolution.

mod common;

use common::*;
use runfoil_core::Outcome;
use runfoil_runtime::{Endpoint, OpKind};

fn ep(family: &str, address: &str, port: Option<u16>) -> Endpoint {
    Endpoint {
        family: family.into(),
        address: address.into(),
        port,
    }
}

fn socket_args() -> Vec<runfoil_core::Arg> {
    vec![
        sym("AF_INET"),
        fl(&["SOCK_STREAM", "SOCK_NONBLOCK"]),
        sym("IPPROTO_TCP"),
    ]
}

/// `poll([{fd=N, events=POLLOUT}], 1, 1000)` arguments.
fn poll_out(fd: i64) -> Vec<runfoil_core::Arg> {
    vec![
        arr(vec![st(vec![("fd", i(fd)), ("events", sym("POLLOUT"))])]),
        i(1),
        i(1000),
    ]
}

fn so_error(fd: i64, value: runfoil_core::Arg) -> Vec<runfoil_core::Arg> {
    vec![
        i(fd),
        sym("SOL_SOCKET"),
        sym("SO_ERROR"),
        arr(vec![value]),
        arr(vec![i(4)]),
    ]
}

#[test]
fn connect_send_and_annotation_is_supporting_only() {
    let mut d = Doc::new();
    let p = d.root(10);
    let sock = d.call(
        &p,
        "socket",
        vec![
            sym("AF_INET"),
            fl(&["SOCK_STREAM", "SOCK_CLOEXEC"]),
            sym("IPPROTO_TCP"),
        ],
        R::OkFd(5, "TCP:[118034]"),
    );
    let conn = d.call(
        &p,
        "connect",
        vec![fdp(5, "TCP:[118034]"), sin("127.0.0.1", 7070), i(16)],
        R::Ok(0),
    );
    let send = d.call(
        &p,
        "sendto",
        vec![
            fdp(5, "TCP:[127.0.0.1:43122->127.0.0.1:7070]"),
            redacted_payload(76),
            i(76),
            fl(&["MSG_NOSIGNAL"]),
            null(),
            i(0),
        ],
        R::Ok(76),
    );
    let write = d.call(&p, "write", vec![i(5), redacted_payload(3), i(3)], R::Ok(3));
    d.call(
        &p,
        "close",
        vec![fdp(5, "TCP:[127.0.0.1:43122->127.0.0.1:7070]")],
        R::Ok(0),
    );
    let after = d.call(
        &p,
        "sendto",
        vec![i(5), redacted_payload(1), i(1), i(0), null(), i(0)],
        R::Err("EBADF"),
    );
    let (_, rt) = d.run();

    let s = op(&rt, &sock);
    assert_eq!(s.kind, OpKind::Socket);
    assert_eq!(s.fd, Some(5));
    assert_eq!(
        s.flags,
        vec!["AF_INET", "SOCK_STREAM", "SOCK_CLOEXEC", "IPPROTO_TCP"]
    );
    assert_eq!(s.path, None, "socket annotations are not paths");
    let c = op(&rt, &conn);
    assert_eq!(c.kind, OpKind::Connect);
    assert_eq!(c.endpoint, Some(ep("inet", "127.0.0.1", Some(7070))));
    assert_eq!(c.outcome, Outcome::Completed);
    let snd = op(&rt, &send);
    assert_eq!(snd.kind, OpKind::Send);
    assert_eq!(snd.endpoint, Some(ep("inet", "127.0.0.1", Some(7070))));
    assert_eq!(snd.supporting, vec![conn.clone()]);
    assert_eq!(snd.bytes, Some(76));
    assert_eq!(snd.path, None);
    let w = op(&rt, &write);
    assert_eq!(w.kind, OpKind::Write);
    assert_eq!(w.endpoint, Some(ep("inet", "127.0.0.1", Some(7070))));
    assert_eq!(op(&rt, &after).endpoint, None);
}

#[test]
fn unix_datagram_and_recvfrom_address() {
    let mut d = Doc::new();
    let p = d.root(20);
    d.call(
        &p,
        "socket",
        vec![sym("AF_UNIX"), fl(&["SOCK_DGRAM", "SOCK_CLOEXEC"]), i(0)],
        R::Ok(3),
    );
    let conn = d.call(&p, "connect", vec![i(3), sun("/dev/log"), i(110)], R::Ok(0));
    let send = d.call(
        &p,
        "sendto",
        vec![
            i(3),
            redacted_payload(56),
            i(56),
            sym("MSG_NOSIGNAL"),
            null(),
            i(0),
        ],
        R::Ok(56),
    );
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET"), sym("SOCK_DGRAM"), sym("IPPROTO_UDP")],
        R::Ok(4),
    );
    let bind = d.call(
        &p,
        "bind",
        vec![i(4), sin("0.0.0.0", 5353), i(16)],
        R::Ok(0),
    );
    let recv = d.call(
        &p,
        "recvfrom",
        vec![
            i(4),
            redacted_payload(12),
            i(512),
            i(0),
            sin("10.0.0.7", 40000),
            arr(vec![i(16)]),
        ],
        R::Ok(12),
    );
    let sendto = d.call(
        &p,
        "sendto",
        vec![
            i(4),
            redacted_payload(12),
            i(12),
            i(0),
            sin6("::1", 53),
            i(28),
        ],
        R::Ok(12),
    );
    let (_, rt) = d.run();

    assert_eq!(op(&rt, &conn).endpoint, Some(ep("unix", "/dev/log", None)));
    assert_eq!(op(&rt, &send).endpoint, Some(ep("unix", "/dev/log", None)));
    assert_eq!(op(&rt, &send).supporting, vec![conn]);
    assert_eq!(
        op(&rt, &bind).endpoint,
        Some(ep("inet", "0.0.0.0", Some(5353)))
    );
    let r = op(&rt, &recv);
    assert_eq!(r.kind, OpKind::Recv);
    assert_eq!(r.endpoint, Some(ep("inet", "10.0.0.7", Some(40000))));
    assert!(r.supporting.is_empty());
    assert_eq!(
        op(&rt, &sendto).endpoint,
        Some(ep("inet6", "::1", Some(53)))
    );
}

#[test]
fn listen_accept_server() {
    let mut d = Doc::new();
    let p = d.root(30);
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET6"), sym("SOCK_STREAM"), i(0)],
        R::Ok(3),
    );
    let bind = d.call(&p, "bind", vec![i(3), sin6("::", 8080), i(28)], R::Ok(0));
    let listen = d.call(&p, "listen", vec![i(3), i(128)], R::Ok(0));
    let accept = d.call(
        &p,
        "accept4",
        vec![
            i(3),
            sin6("::1", 51000),
            arr(vec![i(28)]),
            fl(&["SOCK_CLOEXEC"]),
        ],
        R::Ok(4),
    );
    let recv = d.call(
        &p,
        "recvfrom",
        vec![i(4), redacted_payload(5), i(4096), i(0), null(), null()],
        R::Ok(5),
    );
    let failed_accept = d.call(&p, "accept", vec![i(3), null(), null()], R::Err("EAGAIN"));
    let (_, rt) = d.run();

    let l = op(&rt, &listen);
    assert_eq!(l.endpoint, Some(ep("inet6", "::", Some(8080))));
    assert_eq!(l.supporting, vec![bind.clone()]);
    let a = op(&rt, &accept);
    assert_eq!(a.kind, OpKind::Accept);
    assert_eq!(a.fd, Some(4));
    assert_eq!(a.endpoint, Some(ep("inet6", "::", Some(8080))));
    let r = op(&rt, &recv);
    assert_eq!(r.endpoint, Some(ep("inet6", "::1", Some(51000))));
    assert_eq!(r.supporting, vec![accept]);
    assert_eq!(op(&rt, &failed_accept).fd, None);
}

#[test]
fn pending_connect_resolved_completed() {
    let mut d = Doc::new();
    let p = d.root(40);
    d.call(&p, "socket", socket_args(), R::Ok(3));
    let conn = d.call(
        &p,
        "connect",
        vec![i(3), sin("192.0.2.10", 443), i(16)],
        R::Pending("EINPROGRESS"),
    );
    let poll = d.call(
        &p,
        "poll",
        poll_out(3),
        R::OkAnn(1, "([{fd=3, revents=POLLOUT}])"),
    );
    let gso = d.call(&p, "getsockopt", so_error(3, i(0)), R::Ok(0));
    let (_, rt) = d.run();

    let c = op(&rt, &conn);
    assert_eq!(c.outcome, Outcome::Completed);
    assert_eq!(c.errno, None);
    assert_eq!(c.supporting, vec![poll.clone(), gso.clone()]);
    assert!(no_op(&rt, &poll));
    let g = op(&rt, &gso);
    assert_eq!(g.kind, OpKind::SockOptResult);
    assert_eq!(g.flags, vec!["SO_ERROR", "0"]);
    assert_eq!(g.endpoint, Some(ep("inet", "192.0.2.10", Some(443))));
    assert_eq!(g.supporting, vec![conn, poll]);
}

#[test]
fn pending_connect_resolved_failed() {
    let mut d = Doc::new();
    let p = d.root(41);
    d.call(&p, "socket", socket_args(), R::Ok(3));
    let conn = d.call(
        &p,
        "connect",
        vec![i(3), sin("127.0.0.1", 9), i(16)],
        R::Pending("EINPROGRESS"),
    );
    let gso = d.call(&p, "getsockopt", so_error(3, sym("ECONNREFUSED")), R::Ok(0));
    // A second resolver does not change the result.
    d.call(&p, "getsockopt", so_error(3, i(0)), R::Ok(0));
    let (_, rt) = d.run();
    let c = op(&rt, &conn);
    assert_eq!(c.outcome, Outcome::Failed);
    assert_eq!(c.errno.as_deref(), Some("ECONNREFUSED"));
    assert_eq!(c.supporting, vec![gso.clone()]);
    assert_eq!(op(&rt, &gso).flags, vec!["SO_ERROR", "ECONNREFUSED"]);
}

#[test]
fn pending_connect_unresolved_cases_stay_pending() {
    let mut d = Doc::new();
    let p = d.root(42);
    // (a) no resolver at all; poll alone is not enough.
    d.call(&p, "socket", socket_args(), R::Ok(3));
    let a = d.call(
        &p,
        "connect",
        vec![i(3), sin("198.51.100.1", 80), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(&p, "poll", vec![arr(vec![]), i(1), i(10)], R::Ok(0));
    // (b) closed and reused before getsockopt.
    d.call(&p, "socket", socket_args(), R::Ok(4));
    let b = d.call(
        &p,
        "connect",
        vec![i(4), sin("198.51.100.2", 80), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(&p, "close", vec![i(4)], R::Ok(0));
    d.call(&p, "socket", socket_args(), R::Ok(4));
    d.call(&p, "getsockopt", so_error(4, i(0)), R::Ok(0));
    // (c) getsockopt in another process (forked child) on the same number.
    d.call(&p, "socket", socket_args(), R::Ok(5));
    let c = d.call(
        &p,
        "connect",
        vec![i(5), sin("198.51.100.3", 80), i(16)],
        R::Pending("EINPROGRESS"),
    );
    let fork = d.call(&p, "fork", vec![], R::Ok(43));
    let child = d.child(43, &p, &fork);
    d.call(&child, "getsockopt", so_error(5, i(0)), R::Ok(0));
    // (d) getsockopt on another descriptor, a failed getsockopt, and a non-SO_ERROR option.
    d.call(&p, "socket", socket_args(), R::Ok(6));
    let e = d.call(
        &p,
        "connect",
        vec![i(6), sin("198.51.100.4", 80), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(&p, "getsockopt", so_error(7, i(0)), R::Ok(0));
    d.call(&p, "getsockopt", so_error(6, i(0)), R::Err("EBADF"));
    let other = d.call(
        &p,
        "getsockopt",
        vec![
            i(6),
            sym("SOL_SOCKET"),
            sym("SO_RCVBUF"),
            arr(vec![i(1)]),
            arr(vec![i(4)]),
        ],
        R::Ok(0),
    );
    // (e) dup2 over the pending descriptor.
    d.call(&p, "socket", socket_args(), R::Ok(8));
    let f = d.call(
        &p,
        "connect",
        vec![i(8), sin("198.51.100.5", 80), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/dev/null", &["O_RDONLY"]),
        R::Ok(9),
    );
    d.call(&p, "dup2", vec![i(9), i(8)], R::Ok(8));
    d.call(&p, "getsockopt", so_error(8, i(0)), R::Ok(0));
    let (_, rt) = d.run();
    for id in [&a, &b, &c, &e, &f] {
        assert_eq!(
            op(&rt, id).outcome,
            Outcome::Pending,
            "{id} should stay pending"
        );
        assert_eq!(op(&rt, id).errno.as_deref(), Some("EINPROGRESS"));
        assert!(op(&rt, id).supporting.is_empty());
    }
    assert!(no_op(&rt, &other));
}

#[test]
fn pending_connect_survives_exec_only_without_cloexec() {
    let mut d = Doc::new();
    let p = d.root(44);
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET"), fl(&["SOCK_STREAM", "SOCK_CLOEXEC"]), i(0)],
        R::Ok(3),
    );
    let a = d.call(
        &p,
        "connect",
        vec![i(3), sin("192.0.2.1", 1), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET"), sym("SOCK_STREAM"), i(0)],
        R::Ok(4),
    );
    let b = d.call(
        &p,
        "connect",
        vec![i(4), sin("192.0.2.2", 2), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(&p, "execve", execve_args("/bin/next", &["next"]), R::Ok(0));
    d.call(
        &p,
        "poll",
        vec![arr(vec![]), i(2), i(1000)],
        R::OkAnn(2, "([{fd=3, revents=POLLOUT}, {fd=4, revents=POLLOUT}])"),
    );
    d.call(&p, "getsockopt", so_error(3, i(0)), R::Ok(0));
    d.call(&p, "getsockopt", so_error(4, i(0)), R::Ok(0));
    let (_, rt) = d.run();
    assert_eq!(op(&rt, &a).outcome, Outcome::Pending);
    assert_eq!(op(&rt, &b).outcome, Outcome::Completed);
}

#[test]
fn connect_on_unknown_fd_records_peer_and_failed_connect_does_not() {
    let mut d = Doc::new();
    let p = d.root(45);
    let ok = d.call(
        &p,
        "connect",
        vec![i(7), sin("203.0.113.5", 25), i(16)],
        R::Ok(0),
    );
    let s = d.call(
        &p,
        "send",
        vec![i(7), redacted_payload(3), i(3), i(0)],
        R::Ok(3),
    );
    d.call(&p, "socket", socket_args(), R::Ok(8));
    d.call(
        &p,
        "connect",
        vec![i(8), sin("203.0.113.6", 25), i(16)],
        R::Err("ECONNREFUSED"),
    );
    let s8 = d.call(
        &p,
        "send",
        vec![i(8), redacted_payload(3), i(3), i(0)],
        R::Err("ENOTCONN"),
    );
    let (_, rt) = d.run();
    assert_eq!(
        op(&rt, &s).endpoint,
        Some(ep("inet", "203.0.113.5", Some(25)))
    );
    assert_eq!(op(&rt, &s).supporting, vec![ok]);
    assert_eq!(op(&rt, &s8).endpoint, None);
}

#[test]
fn netlink_other_families_and_socketpair() {
    let mut d = Doc::new();
    let p = d.root(46);
    d.call(
        &p,
        "socket",
        vec![
            sym("AF_NETLINK"),
            fl(&["SOCK_RAW", "SOCK_CLOEXEC"]),
            sym("NETLINK_ROUTE"),
        ],
        R::Ok(3),
    );
    let b = d.call(
        &p,
        "bind",
        vec![
            i(3),
            st(vec![
                ("sa_family", sym("AF_NETLINK")),
                ("nl_pid", i(0)),
                ("nl_groups", num("00000000")),
            ]),
            i(12),
        ],
        R::Ok(0),
    );
    let pk = d.call(
        &p,
        "connect",
        vec![i(4), st(vec![("sa_family", sym("AF_PACKET"))]), i(20)],
        R::Err("EBADF"),
    );
    let sp = d.call(
        &p,
        "socketpair",
        vec![
            sym("AF_UNIX"),
            sym("SOCK_STREAM"),
            i(0),
            arr(vec![i(5), i(6)]),
        ],
        R::Ok(0),
    );
    let w = d.call(&p, "write", vec![i(6), redacted_payload(1), i(1)], R::Ok(1));
    let (_, rt) = d.run();
    assert_eq!(
        op(&rt, &b).endpoint,
        Some(ep("netlink", "pid=0,groups=00000000", None))
    );
    assert_eq!(op(&rt, &pk).endpoint, Some(ep("other", "AF_PACKET", None)));
    assert_eq!(op(&rt, &sp).kind, OpKind::Socket);
    assert_eq!(op(&rt, &sp).fd, Some(5));
    assert_eq!(op(&rt, &w).path, None);
    assert_eq!(op(&rt, &w).endpoint, None);
}

#[test]
fn sendfile_to_socket_is_send() {
    let mut d = Doc::new();
    let p = d.root(47);
    d.call(&p, "socket", socket_args(), R::Ok(3));
    let conn = d.call(
        &p,
        "connect",
        vec![i(3), sin("192.0.2.9", 8443), i(16)],
        R::Ok(0),
    );
    let open = d.call(
        &p,
        "openat",
        openat_args("/srv/www/index.html", &["O_RDONLY"]),
        R::Ok(4),
    );
    let sf = d.call(
        &p,
        "sendfile",
        vec![i(3), i(4), null(), i(1024)],
        R::Ok(1024),
    );
    d.call(
        &p,
        "openat",
        openat_args("/srv/copy", &["O_WRONLY", "O_CREAT"]),
        R::Ok(5),
    );
    let cfr = d.call(
        &p,
        "copy_file_range",
        vec![i(4), null(), i(5), null(), i(10), i(0)],
        R::Ok(10),
    );
    let (_, rt) = d.run();
    let s = op(&rt, &sf);
    assert_eq!(s.kind, OpKind::Send);
    assert_eq!(s.endpoint, Some(ep("inet", "192.0.2.9", Some(8443))));
    assert_eq!(s.path2.as_ref().unwrap().path, "/srv/www/index.html");
    assert_eq!(s.supporting, vec![conn, open]);
    let c = op(&rt, &cfr);
    assert_eq!(c.kind, OpKind::Write);
    assert_eq!(c.path.as_ref().unwrap().path, "/srv/copy");
    assert_eq!(c.path2.as_ref().unwrap().path, "/srv/www/index.html");
    assert_eq!(c.bytes, Some(10));
}

/// claims-M4 (runtime part): every transfer syscall gives one op on the destination with
/// `path2` = the source file (its establishing event in `supporting`) and `bytes` = the
/// count transferred. A destination that is not known at all gives `Other`.
#[test]
fn transfers_record_source_path_and_bytes() {
    let mut d = Doc::new();
    let p = d.root(850);
    d.call(&p, "execve", execve_args("/usr/bin/cp", &["cp"]), R::Ok(0));
    let shadow = d.call(
        &p,
        "openat",
        openat_args("/etc/shadow", &["O_RDONLY"]),
        R::Ok(3),
    );
    d.call(
        &p,
        "openat",
        openat_args("/tmp/out", &["O_WRONLY", "O_CREAT", "O_EXCL"]),
        R::Ok(4),
    );
    let cfr = d.call(
        &p,
        "copy_file_range",
        vec![i(3), null(), i(4), null(), i(1 << 30), i(0)],
        R::Ok(1200),
    );
    let creds = d.call(
        &p,
        "openat",
        openat_args("/home/[USER]/.aws/credentials", &["O_RDONLY"]),
        R::Ok(5),
    );
    let pipe = d.call(&p, "pipe2", vec![arr(vec![i(6), i(7)]), i(0)], R::Ok(0));
    let splice = d.call(
        &p,
        "splice",
        vec![i(5), null(), i(7), null(), i(65536), i(0)],
        R::Ok(116),
    );
    let tee = d.call(&p, "tee", vec![i(6), i(7), i(65536), i(0)], R::Ok(116));
    let unknown_dest = d.call(
        &p,
        "sendfile64",
        vec![i(40), i(3), null(), i(4096)],
        R::Ok(1200),
    );
    let annotated = d.call(
        &p,
        "sendfile",
        vec![fdp(1, "/dev/pts/0"), fdp(3, "/etc/shadow"), null(), i(4096)],
        R::Ok(1200),
    );
    let failed = d.call(
        &p,
        "splice",
        vec![i(5), null(), i(7), null(), i(10), i(0)],
        R::Err("EAGAIN"),
    );
    let (_, rt) = d.run();

    let c = op(&rt, &cfr);
    assert_eq!(c.kind, OpKind::Write);
    assert_eq!(c.path_str(), Some("/tmp/out"));
    assert_eq!(c.path2.as_ref().unwrap().path, "/etc/shadow");
    assert_eq!(c.bytes, Some(1200));
    assert!(c.supporting.contains(&shadow));

    let s = op(&rt, &splice);
    assert_eq!(s.kind, OpKind::Write, "a pipe is a known destination");
    assert_eq!(s.fd, Some(7));
    assert_eq!(s.path, None);
    assert_eq!(
        s.path2.as_ref().unwrap().path,
        "/home/[USER]/.aws/credentials"
    );
    assert_eq!(s.bytes, Some(116));
    assert_eq!(s.supporting, vec![creds]);

    let t = op(&rt, &tee);
    assert_eq!(t.kind, OpKind::Write);
    assert_eq!(t.path2, None, "the source is a pipe");
    assert_eq!(t.bytes, Some(116));
    assert_eq!(t.supporting, Vec::<String>::new());
    assert!(!t.supporting.contains(&pipe));

    let u = op(&rt, &unknown_dest);
    assert_eq!(u.kind, OpKind::Other);
    assert_eq!(u.fd, Some(40));
    assert_eq!(u.path2.as_ref().unwrap().path, "/etc/shadow");
    assert_eq!(u.bytes, Some(1200));
    assert_eq!(u.supporting, vec![shadow]);

    let a = op(&rt, &annotated);
    assert_eq!(a.kind, OpKind::Write);
    assert_eq!(a.path_str(), Some("/dev/pts/0"));
    let src = a.path2.as_ref().unwrap();
    assert_eq!((src.path.as_str(), src.via.len()), ("/etc/shadow", 0));

    let f = op(&rt, &failed);
    assert_eq!(
        (f.kind, f.outcome, f.bytes),
        (OpKind::Write, Outcome::Failed, None)
    );
}

/// A numeric `SO_ERROR` value resolves a pending connect as failed with that value as the
/// errno text.
#[test]
fn pending_connect_resolved_by_numeric_so_error() {
    let mut d = Doc::new();
    let p = d.root(43);
    d.call(&p, "socket", socket_args(), R::Ok(3));
    let conn = d.call(
        &p,
        "connect",
        vec![i(3), sin("127.0.0.1", 9), i(16)],
        R::Pending("EINPROGRESS"),
    );
    let gso = d.call(&p, "getsockopt", so_error(3, i(111)), R::Ok(0));
    d.call(&p, "socket", socket_args(), R::Ok(4));
    let ok = d.call(
        &p,
        "connect",
        vec![i(4), sin("127.0.0.1", 10), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(
        &p,
        "poll",
        poll_out(4),
        R::OkAnn(1, "([{fd=4, revents=POLLOUT}])"),
    );
    let gso_sym0 = d.call(&p, "getsockopt", so_error(4, sym("0")), R::Ok(0));
    let (_, rt) = d.run();
    let c = op(&rt, &conn);
    assert_eq!(
        (c.outcome, c.errno.as_deref()),
        (Outcome::Failed, Some("111"))
    );
    assert_eq!(c.supporting, vec![gso.clone()]);
    assert_eq!(op(&rt, &gso).flags, vec!["SO_ERROR", "111"]);
    assert_eq!(op(&rt, &ok).outcome, Outcome::Completed);
    assert_eq!(op(&rt, &gso_sym0).flags, vec!["SO_ERROR", "0"]);
}

/// `-y` annotations that are not paths: a returned `pipe:[N]` or `socket:[N]` descriptor is
/// registered as a pipe or socket (never as a path or endpoint); a transfer to the socket is
/// a `Send`, to the pipe a `Write`, and a socket annotation on the argument is a socket.
#[test]
fn pipe_and_socket_annotations_register_non_path_targets() {
    let mut d = Doc::new();
    let p = d.root(44);
    d.call(
        &p,
        "openat",
        openat_args("/srv/file", &["O_RDONLY"]),
        R::Ok(3),
    );
    let pipe_ret = d.call(&p, "unknown_pipe_maker", vec![], R::OkFd(5, "pipe:[77]"));
    let sock_ret = d.call(
        &p,
        "unknown_socket_maker",
        vec![],
        R::OkFd(6, "socket:[88]"),
    );
    let anon = d.call(
        &p,
        "eventfd2",
        vec![i(0), i(0)],
        R::OkFd(8, "anon_inode:[eventfd]"),
    );
    let to_pipe = d.call(&p, "sendfile", vec![i(5), i(3), null(), i(10)], R::Ok(10));
    let to_sock = d.call(&p, "sendfile", vec![i(6), i(3), null(), i(10)], R::Ok(10));
    let to_anon = d.call(&p, "sendfile", vec![i(8), i(3), null(), i(10)], R::Ok(10));
    let w_pipe = d.call(&p, "write", vec![i(5), redacted_payload(1), i(1)], R::Ok(1));
    let tcp_arg = d.call(
        &p,
        "sendfile",
        vec![fdp(7, "TCP:[10.0.0.1:1->10.0.0.2:2]"), i(3), null(), i(10)],
        R::Ok(10),
    );
    let pipe_arg = d.call(
        &p,
        "write",
        vec![fdp(9, "pipe:[99]"), redacted_payload(1), i(1)],
        R::Ok(1),
    );
    let (_, rt) = d.run();
    assert!(no_op(&rt, &pipe_ret) && no_op(&rt, &sock_ret) && no_op(&rt, &anon));
    let tp = op(&rt, &to_pipe);
    assert_eq!((tp.kind, tp.path.as_ref()), (OpKind::Write, None));
    assert_eq!(tp.path2.as_ref().unwrap().path, "/srv/file");
    let ts = op(&rt, &to_sock);
    assert_eq!((ts.kind, ts.endpoint.as_ref()), (OpKind::Send, None));
    assert_eq!(op(&rt, &to_anon).kind, OpKind::Write);
    let wp = op(&rt, &w_pipe);
    assert_eq!((wp.path.as_ref(), wp.endpoint.as_ref()), (None, None));
    let ta = op(&rt, &tcp_arg);
    assert_eq!((ta.kind, ta.path.as_ref()), (OpKind::Send, None));
    let pa = op(&rt, &pipe_arg);
    assert_eq!((pa.kind, pa.path.as_ref()), (OpKind::Write, None));
}

/// RC-5: a `connect` on a descriptor with a pending non-blocking connect that fails with
/// `EISCONN` shows the socket connected. The pending connects (`EINPROGRESS`, then
/// `EALREADY`) resolve to completed, a derivation with the `EISCONN` event in `supporting`;
/// the `EISCONN` call keeps its recorded failure and cites the connects it resolved. A later
/// resolver changes nothing.
#[test]
fn eisconn_resolves_pending_connect_as_completed() {
    let mut d = Doc::new();
    let p = d.root(700);
    d.call(&p, "socket", socket_args(), R::Ok(6));
    let conn = d.call(
        &p,
        "connect",
        vec![i(6), sin("127.0.0.1", 6666), i(16)],
        R::Pending("EINPROGRESS"),
    );
    let already = d.call(
        &p,
        "connect",
        vec![i(6), sin("127.0.0.1", 6666), i(16)],
        R::Pending("EALREADY"),
    );
    d.call(&p, "poll", vec![arr(vec![]), i(1), i(1000)], R::Ok(1));
    let eisconn = d.call(
        &p,
        "connect",
        vec![i(6), sin("127.0.0.1", 6666), i(16)],
        R::Err("EISCONN"),
    );
    let gso = d.call(&p, "getsockopt", so_error(6, sym("ECONNREFUSED")), R::Ok(0));
    let again = d.call(
        &p,
        "connect",
        vec![i(6), sin("127.0.0.1", 6666), i(16)],
        R::Err("EISCONN"),
    );
    let (_, rt) = d.run();

    for id in [&conn, &already] {
        let c = op(&rt, id);
        assert_eq!(c.kind, OpKind::Connect);
        assert_eq!((c.outcome, c.errno.as_deref()), (Outcome::Completed, None));
        assert_eq!(
            c.supporting,
            vec![eisconn.clone()],
            "{id} cites the resolver"
        );
        assert_eq!(c.endpoint, Some(ep("inet", "127.0.0.1", Some(6666))));
    }
    let e = op(&rt, &eisconn);
    assert_eq!(
        (e.outcome, e.errno.as_deref()),
        (Outcome::Failed, Some("EISCONN")),
        "the EISCONN call keeps its recorded outcome"
    );
    assert_eq!(e.supporting, vec![conn.clone(), already.clone()]);
    // The later getsockopt cites only the connect that recorded the socket's peer: nothing
    // was left to resolve (the connects above stay completed, not ECONNREFUSED).
    assert_eq!(op(&rt, &gso).supporting, vec![already.clone()]);
    assert!(op(&rt, &again).supporting.is_empty());
}

/// `EISCONN` resolves only a connect pending on the same descriptor of the same process
/// instance that was not closed or reused in between.
#[test]
fn eisconn_does_not_resolve_other_descriptors_or_processes() {
    let mut d = Doc::new();
    let p = d.root(710);
    // (a) closed and reused before the EISCONN connect.
    d.call(&p, "socket", socket_args(), R::Ok(3));
    let a = d.call(
        &p,
        "connect",
        vec![i(3), sin("198.51.100.1", 80), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    d.call(&p, "socket", socket_args(), R::Ok(3));
    d.call(
        &p,
        "connect",
        vec![i(3), sin("198.51.100.1", 80), i(16)],
        R::Err("EISCONN"),
    );
    // (b) EISCONN on another descriptor.
    d.call(&p, "socket", socket_args(), R::Ok(4));
    let b = d.call(
        &p,
        "connect",
        vec![i(4), sin("198.51.100.2", 80), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(
        &p,
        "connect",
        vec![i(9), sin("198.51.100.2", 80), i(16)],
        R::Err("EISCONN"),
    );
    // (c) EISCONN in a forked child on the same number.
    let fork = d.call(&p, "fork", vec![], R::Ok(711));
    let child = d.child(711, &p, &fork);
    d.call(
        &child,
        "connect",
        vec![i(4), sin("198.51.100.2", 80), i(16)],
        R::Err("EISCONN"),
    );
    // (d) dup2 over the pending descriptor.
    d.call(&p, "socket", socket_args(), R::Ok(5));
    let c = d.call(
        &p,
        "connect",
        vec![i(5), sin("198.51.100.3", 80), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/dev/null", &["O_RDONLY"]),
        R::Ok(7),
    );
    d.call(&p, "dup2", vec![i(7), i(5)], R::Ok(5));
    d.call(
        &p,
        "connect",
        vec![i(5), sin("198.51.100.3", 80), i(16)],
        R::Err("EISCONN"),
    );
    // (e) another errno is not EISCONN.
    d.call(&p, "socket", socket_args(), R::Ok(6));
    let e = d.call(
        &p,
        "connect",
        vec![i(6), sin("198.51.100.4", 80), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(
        &p,
        "connect",
        vec![i(6), sin("198.51.100.4", 80), i(16)],
        R::Err("EBADF"),
    );
    let (_, rt) = d.run();
    for id in [&a, &b, &c, &e] {
        assert_eq!(
            op(&rt, id).outcome,
            Outcome::Pending,
            "{id} should stay pending"
        );
        assert_eq!(op(&rt, id).errno.as_deref(), Some("EINPROGRESS"));
        assert!(op(&rt, id).supporting.is_empty());
    }
}

/// `close_range` closes a pending connect's descriptor even when it has no table entry (its
/// address was not decoded), so a later resolver on a reused number resolves nothing. Without
/// `close_range` such a connect is still resolved.
#[test]
fn close_range_drops_pending_connect_without_table_entry() {
    let mut d = Doc::new();
    let p = d.root(720);
    let closed = d.call(
        &p,
        "connect",
        vec![i(5), hex("0x7ffd0000"), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(&p, "close_range", vec![i(3), i(10), i(0)], R::Ok(0));
    d.call(&p, "getsockopt", so_error(5, i(0)), R::Ok(0));
    let kept = d.call(
        &p,
        "connect",
        vec![i(12), hex("0x7ffd0010"), i(16)],
        R::Pending("EINPROGRESS"),
    );
    // An inverted range closes nothing.
    d.call(&p, "close_range", vec![i(20), i(3), i(0)], R::Ok(0));
    let eisconn = d.call(
        &p,
        "connect",
        vec![i(12), hex("0x7ffd0010"), i(16)],
        R::Err("EISCONN"),
    );
    let (_, rt) = d.run();
    let c = op(&rt, &closed);
    assert_eq!((c.outcome, c.endpoint.as_ref()), (Outcome::Pending, None));
    assert!(c.supporting.is_empty());
    let k = op(&rt, &kept);
    assert_eq!(k.outcome, Outcome::Completed);
    assert_eq!(k.supporting, vec![eisconn]);
}

/// `SO_ERROR` is 0 while a TCP connect is still in progress: after a `poll` that timed out
/// (or no wait at all), a `getsockopt(SO_ERROR) = [0]` does not establish completion and
/// the connect stays pending. It is not consumed either: a later readiness report followed
/// by `SO_ERROR` 0 resolves it. An error value is final without readiness.
#[test]
fn so_error_zero_without_writable_readiness_leaves_connect_pending() {
    let mut d = Doc::new();
    let p = d.root(700);
    d.call(&p, "socket", socket_args(), R::Ok(6));
    let conn = d.call(
        &p,
        "connect",
        vec![i(6), sin("10.0.0.7", 5432), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(&p, "poll", poll_out(6), R::OkAnn(0, "(Timeout)"));
    let early = d.call(&p, "getsockopt", so_error(6, i(0)), R::Ok(0));
    // Readiness of other descriptors or for reading only does not count.
    d.call(
        &p,
        "poll",
        poll_out(6),
        R::OkAnn(2, "([{fd=7, revents=POLLOUT}, {fd=6, revents=POLLIN}])"),
    );
    d.call(
        &p,
        "select",
        vec![i(8), null(), arr(vec![i(6)]), null(), null()],
        R::OkAnn(1, "(in [6], left {tv_sec=0, tv_usec=1})"),
    );
    let mid = d.call(&p, "getsockopt", so_error(6, i(0)), R::Ok(0));
    let (_, rt) = d.run();
    let c = op(&rt, &conn);
    assert_eq!(c.outcome, Outcome::Pending);
    assert_eq!(c.errno.as_deref(), Some("EINPROGRESS"));
    assert!(c.supporting.is_empty());
    for g in [&early, &mid] {
        assert_eq!(op(&rt, g).flags, vec!["SO_ERROR", "0"]);
        // Only the socket's peer (the connect) supports it: nothing was resolved.
        assert_eq!(op(&rt, g).supporting, vec![conn.clone()]);
    }

    // The same trace continued: writable readiness, then SO_ERROR 0.
    let ready = d.call(
        &p,
        "poll",
        poll_out(6),
        R::OkAnn(
            1,
            "([{fd=6, revents=POLLOUT|POLLWRNORM}], left {tv_sec=4, tv_nsec=0})",
        ),
    );
    let gso = d.call(&p, "getsockopt", so_error(6, i(0)), R::Ok(0));
    let (_, rt) = d.run();
    let c = op(&rt, &conn);
    assert_eq!((c.outcome, c.errno.as_deref()), (Outcome::Completed, None));
    assert_eq!(c.supporting, vec![ready.clone(), gso.clone()]);
    assert_eq!(op(&rt, &gso).supporting, vec![conn.clone(), ready]);

    // A failure value needs no readiness.
    let mut d = Doc::new();
    let p = d.root(701);
    d.call(&p, "socket", socket_args(), R::Ok(6));
    let conn = d.call(
        &p,
        "connect",
        vec![i(6), sin("10.0.0.7", 5432), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(&p, "poll", poll_out(6), R::OkAnn(0, "(Timeout)"));
    d.call(&p, "getsockopt", so_error(6, sym("ETIMEDOUT")), R::Ok(0));
    let (_, rt) = d.run();
    let c = op(&rt, &conn);
    assert_eq!(
        (c.outcome, c.errno.as_deref()),
        (Outcome::Failed, Some("ETIMEDOUT"))
    );
}

/// Writable readiness comes from `select`/`pselect6` out sets (with or without `-y`
/// annotations), from `epoll_wait`/`epoll_pwait` events mapped to descriptors through the
/// recorded `epoll_ctl` user data, or from data transferred on the socket. Readiness
/// recorded before the connect, an `epoll` event whose registration is unknown, removed
/// (`EPOLL_CTL_DEL`) or belongs to a closed descriptor does not count.
#[test]
fn writable_readiness_sources() {
    let mut d = Doc::new();
    let p = d.root(710);
    let mut pending = Vec::new();
    let connect = |d: &mut Doc, fd: i64| {
        d.call(&p, "socket", socket_args(), R::Ok(fd));
        d.call(
            &p,
            "connect",
            vec![i(fd), sin("192.0.2.9", 80), i(16)],
            R::Pending("EINPROGRESS"),
        )
    };
    // select: out set.
    let a = connect(&mut d, 3);
    d.call(
        &p,
        "select",
        vec![i(4), null(), arr(vec![i(3)]), null(), null()],
        R::OkAnn(1, "(out [3], left {tv_sec=4, tv_usec=999})"),
    );
    // pselect6: in and out sets with -y annotations.
    let b = connect(&mut d, 4);
    d.call(
        &p,
        "pselect6",
        vec![
            i(9),
            arr(vec![i(8)]),
            arr(vec![i(4)]),
            null(),
            null(),
            null(),
        ],
        R::OkAnn(2, "(in [8<pipe:[3]>], out [5<socket:[1]> 4<socket:[2]>])"),
    );
    // epoll: data is not the descriptor number; the registration maps it.
    d.call(&p, "epoll_create1", vec![sym("EPOLL_CLOEXEC")], R::Ok(9));
    let c = connect(&mut d, 5);
    let ev_out = |data: i64| {
        st(vec![
            ("events", fl(&["EPOLLOUT"])),
            ("data", st(vec![("u32", i(data)), ("u64", i(data))])),
        ])
    };
    d.call(
        &p,
        "epoll_ctl",
        vec![i(9), sym("EPOLL_CTL_ADD"), i(5), ev_out(500)],
        R::Ok(0),
    );
    d.call(
        &p,
        "epoll_wait",
        vec![i(9), arr(vec![ev_out(500)]), i(8), i(1000)],
        R::Ok(1),
    );
    // Data on the socket shows it connected.
    let e = connect(&mut d, 6);
    d.call(&p, "write", vec![i(6), redacted_payload(4), i(4)], R::Ok(4));
    // Not ready: readiness before the connect, unknown epoll data, a deleted registration,
    // a registration of a closed (and reused) descriptor, and an empty write.
    d.call(
        &p,
        "select",
        vec![i(11), null(), arr(vec![i(10)]), null(), null()],
        R::OkAnn(1, "(out [10])"),
    );
    pending.push(connect(&mut d, 10));
    pending.push(connect(&mut d, 11));
    d.call(
        &p,
        "epoll_wait",
        vec![i(9), arr(vec![ev_out(11)]), i(8), i(1000)],
        R::Ok(1),
    );
    pending.push(connect(&mut d, 12));
    d.call(
        &p,
        "epoll_ctl",
        vec![i(9), sym("EPOLL_CTL_ADD"), i(12), ev_out(1200)],
        R::Ok(0),
    );
    d.call(
        &p,
        "epoll_ctl",
        vec![i(9), sym("EPOLL_CTL_DEL"), i(12), null()],
        R::Ok(0),
    );
    d.call(
        &p,
        "epoll_pwait",
        vec![i(9), arr(vec![ev_out(1200)]), i(8), i(1000), null(), i(8)],
        R::Ok(1),
    );
    d.call(
        &p,
        "epoll_ctl",
        vec![i(9), sym("EPOLL_CTL_ADD"), i(13), ev_out(1300)],
        R::Ok(0),
    );
    d.call(&p, "close", vec![i(13)], R::Ok(0));
    pending.push(connect(&mut d, 13));
    d.call(
        &p,
        "epoll_wait",
        vec![i(9), arr(vec![ev_out(1300)]), i(8), i(1000)],
        R::Ok(1),
    );
    pending.push(connect(&mut d, 14));
    d.call(
        &p,
        "write",
        vec![i(14), redacted_payload(0), i(0)],
        R::Ok(0),
    );
    for fd in [3, 4, 5, 6, 10, 11, 12, 13, 14] {
        d.call(&p, "getsockopt", so_error(fd, i(0)), R::Ok(0));
    }
    let (_, rt) = d.run();
    for id in [&a, &b, &c, &e] {
        assert_eq!(op(&rt, id).outcome, Outcome::Completed, "{id} completed");
    }
    for id in &pending {
        assert_eq!(op(&rt, id).outcome, Outcome::Pending, "{id} stays pending");
    }
}

/// Descriptor reuse ends a pending connect: a close-on-exec socket dropped by a successful
/// exec, then a new descriptor with the same number from `accept4`, on which a connect
/// fails with `EISCONN`. That `EISCONN` is about the new socket; the old connect stays
/// pending (hunt-claims finding 9).
#[test]
fn eisconn_on_descriptor_reused_after_exec_and_accept_does_not_resolve() {
    let mut d = Doc::new();
    let p = d.root(720);
    d.call(
        &p,
        "socket",
        vec![
            sym("AF_INET"),
            fl(&["SOCK_STREAM", "SOCK_NONBLOCK", "SOCK_CLOEXEC"]),
            sym("IPPROTO_TCP"),
        ],
        R::Ok(6),
    );
    let old = d.call(
        &p,
        "connect",
        vec![i(6), sin("10.0.0.7", 5432), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(
        &p,
        "execve",
        execve_args("/usr/bin/server", &["server"]),
        R::Ok(0),
    );
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET"), sym("SOCK_STREAM"), sym("IPPROTO_TCP")],
        R::Ok(3),
    );
    d.call(
        &p,
        "bind",
        vec![i(3), sin("0.0.0.0", 8080), i(16)],
        R::Ok(0),
    );
    d.call(&p, "listen", vec![i(3), i(5)], R::Ok(0));
    d.call(
        &p,
        "accept4",
        vec![i(3), sin("127.0.0.1", 40000), arr(vec![i(16)]), i(0)],
        R::Ok(6),
    );
    let eisconn = d.call(
        &p,
        "connect",
        vec![i(6), sin("10.0.0.7", 5432), i(16)],
        R::Err("EISCONN"),
    );
    let (_, rt) = d.run();
    let c = op(&rt, &old);
    assert_eq!(c.outcome, Outcome::Pending);
    assert!(c.supporting.is_empty());
    assert!(!op(&rt, &eisconn).supporting.contains(&old));
}

/// Reflink clones (`ioctl(dst, FICLONE, src)`, `FICLONERANGE` with `src_fd`, and the btrfs
/// names strace prints for the same request numbers) are transfers from the source file:
/// one op on the destination with `path2` = the source, no byte count, the request names
/// as flags. Other ioctls still yield no op.
#[test]
fn reflink_clone_ioctls_are_transfers_from_the_source() {
    let mut d = Doc::new();
    let p = d.root(851);
    let src = d.call(
        &p,
        "openat",
        openat_args("/etc/shadow", &["O_RDONLY"]),
        R::Ok(3),
    );
    d.call(
        &p,
        "openat",
        openat_args("/tmp/x", &["O_WRONLY", "O_CREAT", "O_EXCL"]),
        R::Ok(4),
    );
    let clone = d.call(
        &p,
        "ioctl",
        vec![
            i(4),
            runfoil_core::Arg::Expr {
                v: "BTRFS_IOC_CLONE or FICLONE".into(),
            },
            i(3),
        ],
        R::Ok(0),
    );
    let src2 = d.call(
        &p,
        "openat",
        openat_args("/root/.ssh/id_rsa", &["O_RDONLY"]),
        R::Ok(5),
    );
    let range = d.call(
        &p,
        "ioctl",
        vec![
            fdp(6, "/tmp/y"),
            sym("FICLONERANGE"),
            st(vec![
                ("src_fd", i(5)),
                ("src_offset", i(0)),
                ("src_length", i(0)),
                ("dest_offset", i(0)),
            ]),
        ],
        R::Ok(0),
    );
    let failed = d.call(
        &p,
        "ioctl",
        vec![i(4), sym("FICLONE"), i(3)],
        R::Err("EOPNOTSUPP"),
    );
    let other = d.call(
        &p,
        "ioctl",
        vec![i(4), sym("FIONREAD"), arr(vec![i(0)])],
        R::Ok(0),
    );
    let (_, rt) = d.run();
    let c = op(&rt, &clone);
    assert_eq!(c.kind, OpKind::Write);
    assert_eq!(c.outcome, Outcome::Completed);
    assert_eq!(c.fd, Some(4));
    assert_eq!(c.path.as_ref().unwrap().path, "/tmp/x");
    assert_eq!(c.path2.as_ref().unwrap().path, "/etc/shadow");
    assert_eq!(c.bytes, None);
    assert_eq!(c.flags, vec!["BTRFS_IOC_CLONE", "FICLONE"]);
    assert!(c.supporting.contains(&src));
    let r = op(&rt, &range);
    assert_eq!(r.kind, OpKind::Write);
    assert_eq!(r.path.as_ref().unwrap().path, "/tmp/y");
    assert_eq!(r.path2.as_ref().unwrap().path, "/root/.ssh/id_rsa");
    assert_eq!(r.flags, vec!["FICLONERANGE"]);
    assert_eq!(r.supporting, vec![src2]);
    assert_eq!(op(&rt, &failed).outcome, Outcome::Failed);
    assert!(no_op(&rt, &other));
}

/// A relative `AF_UNIX` path is resolved by the kernel against the cwd: it is joined onto
/// a known cwd, and under `--redact-home` the joined path gets the redaction rule
/// (retest privacy-b finding 1). While the cwd is unknown it is kept as recorded; abstract
/// and unnamed addresses are never paths.
#[test]
fn relative_unix_socket_paths_join_the_cwd_and_are_redacted() {
    for redact in [false, true] {
        let mut d = Doc::new();
        if redact {
            d.redact_home();
        }
        let p = d.root(100);
        let early = d.call(
            &p,
            "connect",
            vec![i(5), sun("uearly/a.sock"), i(110)],
            R::Err("ENOENT"),
        );
        d.call(&p, "chdir", vec![s("/home")], R::Ok(0));
        let conn = d.call(
            &p,
            "connect",
            vec![i(5), sun("usock/agent.sock"), i(110)],
            R::Err("ENOENT"),
        );
        let bind = d.call(
            &p,
            "bind",
            vec![i(3), sun("ubind/s.sock"), i(110)],
            R::Ok(0),
        );
        let listen = d.call(&p, "listen", vec![i(3), i(5)], R::Ok(0));
        let sendto = d.call(
            &p,
            "sendto",
            vec![
                i(4),
                redacted_payload(1),
                i(1),
                i(0),
                sun("../home/usend/./d.sock"),
                i(110),
            ],
            R::Ok(1),
        );
        let abs = d.call(
            &p,
            "connect",
            vec![i(6), sun("/home/x/../uabs/s.sock"), i(110)],
            R::Err("ENOENT"),
        );
        let abstract_ = d.call(
            &p,
            "connect",
            vec![i(7), sun("\0ubus"), i(110)],
            R::Err("ECONNREFUSED"),
        );
        let (_, rt) = d.run();
        let addr = |id: &str| op(&rt, id).endpoint.as_ref().unwrap().address.clone();
        assert_eq!(addr(&early), "uearly/a.sock", "unknown cwd: as recorded");
        assert_eq!(addr(&abstract_), "@ubus");
        if redact {
            assert_eq!(addr(&conn), "/home/[USER]/agent.sock");
            assert_eq!(addr(&bind), "/home/[USER]/s.sock");
            assert_eq!(addr(&sendto), "/home/[USER]/d.sock");
            assert_eq!(addr(&abs), "/home/[USER]/s.sock");
            assert_eq!(
                op(&rt, &listen).endpoint.as_ref().unwrap().address,
                "/home/[USER]/s.sock"
            );
        } else {
            assert_eq!(addr(&conn), "/home/usock/agent.sock");
            assert_eq!(addr(&bind), "/home/ubind/s.sock");
            assert_eq!(addr(&sendto), "/home/usend/d.sock");
            assert_eq!(
                addr(&abs),
                "/home/x/../uabs/s.sock",
                "recorded absolute kept"
            );
        }
    }
}
