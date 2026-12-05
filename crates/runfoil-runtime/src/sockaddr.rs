//! Endpoint extraction from decoded `sockaddr` structures.
//!
//! Recognized shapes (as strace prints them):
//!
//! * `{sa_family=AF_INET, sin_port=htons(N), sin_addr=inet_addr("a.b.c.d")}`
//! * `{sa_family=AF_INET6, sin6_port=htons(N), ..., inet_pton(AF_INET6, "::1", &sin6_addr), ...}`
//!   (the `inet_pton` call may be positional or the value of `sin6_addr`)
//! * `{sa_family=AF_UNIX, sun_path="/path"}`; abstract sockets `sun_path=@"name"` (or a
//!   leading NUL) become `@name`; a missing `sun_path` is `<unnamed>`
//! * `{sa_family=AF_NETLINK, nl_pid=N, nl_groups=G}` → `pid=N,groups=G`
//! * any other family → family `other`, address = the family token

use runfoil_core::Arg;

use crate::args::{field, scalar_text, unwrap_inout};
use crate::path::hex_to_text;
use crate::types::Endpoint;

/// Maps an address-family token (`AF_INET`, `PF_UNIX`, ...) to the endpoint family name.
fn family_name(token: &str) -> &'static str {
    match token {
        "AF_INET" | "PF_INET" => "inet",
        "AF_INET6" | "PF_INET6" => "inet6",
        "AF_UNIX" | "AF_LOCAL" | "AF_FILE" | "PF_UNIX" | "PF_LOCAL" | "PF_FILE" => "unix",
        "AF_NETLINK" | "PF_NETLINK" => "netlink",
        _ => "other",
    }
}

/// Extracts an endpoint from a decoded socket address. `None` when `arg` is not a
/// structure with a `sa_family` field (e.g. `NULL`, a raw pointer, or redacted).
pub(crate) fn endpoint_from_sockaddr(arg: &Arg) -> Option<Endpoint> {
    let arg = unwrap_inout(arg);
    let fam = scalar_text(unwrap_inout(field(arg, "sa_family")?))?;
    let family = family_name(&fam);
    let ep = match family {
        "inet" => Endpoint {
            family: family.into(),
            address: field(arg, "sin_addr")
                .and_then(address_text)
                .unwrap_or_else(|| "?".into()),
            port: field(arg, "sin_port").and_then(port_of),
        },
        "inet6" => Endpoint {
            family: family.into(),
            address: field(arg, "sin6_addr")
                .and_then(address_text)
                .or_else(|| positional_inet_pton(arg))
                .unwrap_or_else(|| "?".into()),
            port: field(arg, "sin6_port").and_then(port_of),
        },
        "unix" => Endpoint {
            family: family.into(),
            address: field(arg, "sun_path")
                .and_then(unix_path)
                .unwrap_or_else(|| "<unnamed>".into()),
            port: None,
        },
        "netlink" => {
            let pid = field(arg, "nl_pid")
                .and_then(|a| scalar_text(unwrap_inout(a)))
                .unwrap_or_else(|| "?".into());
            let address = match field(arg, "nl_groups").and_then(|a| scalar_text(unwrap_inout(a))) {
                Some(g) => format!("pid={pid},groups={g}"),
                None => format!("pid={pid}"),
            };
            Endpoint {
                family: family.into(),
                address,
                port: None,
            }
        }
        _ => Endpoint {
            family: "other".into(),
            address: fam,
            port: None,
        },
    };
    Some(ep)
}

/// Address text from `inet_addr("...")`, `inet_pton(AF, "...", ...)` or a plain scalar.
fn address_text(arg: &Arg) -> Option<String> {
    match unwrap_inout(arg) {
        Arg::Call { name, args } if name == "inet_addr" || name == "inet_pton" => {
            args.iter().find_map(|a| match a {
                Arg::Str { v, .. } => Some(v.clone()),
                _ => None,
            })
        }
        other => scalar_text(other),
    }
}

/// `inet_pton(...)` appearing as a positional member of the structure.
fn positional_inet_pton(arg: &Arg) -> Option<String> {
    match arg {
        Arg::Struct { v, .. } => v.iter().find_map(|f| match &f.v {
            Arg::Call { name, .. } if name == "inet_pton" => address_text(&f.v),
            _ => None,
        }),
        _ => None,
    }
}

/// Port from `htons(N)` or a plain integer.
fn port_of(arg: &Arg) -> Option<u16> {
    let n = match unwrap_inout(arg) {
        Arg::Call { name, args } if name == "htons" => args.first().and_then(Arg::as_int),
        other => other.as_int(),
    }?;
    u16::try_from(n).ok()
}

/// `sun_path` value: plain path, or `@name` for the abstract namespace.
fn unix_path(arg: &Arg) -> Option<String> {
    match unwrap_inout(arg) {
        Arg::Str { v, .. } => Some(match v.strip_prefix('\0') {
            Some(rest) => format!("@{rest}"),
            None => v.clone(),
        }),
        Arg::Bytes { hex, .. } => {
            let text = hex_to_text(hex);
            Some(match hex.strip_prefix("00") {
                Some(rest) => format!("@{}", hex_to_text(rest)),
                None => text,
            })
        }
        Arg::Expr { v } => {
            let t = v.trim();
            Some(match t.strip_prefix('@') {
                Some(rest) => format!("@{}", rest.trim_matches('"')),
                None => t.trim_matches('"').to_string(),
            })
        }
        other => scalar_text(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runfoil_core::Field;

    fn f(k: Option<&str>, v: Arg) -> Field {
        Field {
            k: k.map(str::to_string),
            v,
        }
    }
    fn st(fields: Vec<Field>) -> Arg {
        Arg::Struct {
            v: fields,
            truncated: false,
        }
    }
    fn sym(s: &str) -> Arg {
        Arg::Sym { v: s.into() }
    }
    fn s(v: &str) -> Arg {
        Arg::Str {
            v: v.into(),
            truncated: false,
        }
    }
    fn call(name: &str, args: Vec<Arg>) -> Arg {
        Arg::Call {
            name: name.into(),
            args,
        }
    }

    #[test]
    fn inet() {
        let a = st(vec![
            f(Some("sa_family"), sym("AF_INET")),
            f(Some("sin_port"), call("htons", vec![Arg::Int { v: 7070 }])),
            f(Some("sin_addr"), call("inet_addr", vec![s("127.0.0.1")])),
        ]);
        let ep = endpoint_from_sockaddr(&a).unwrap();
        assert_eq!(ep.family, "inet");
        assert_eq!(ep.address, "127.0.0.1");
        assert_eq!(ep.port, Some(7070));
        assert_eq!(ep.key(), "inet:127.0.0.1:7070");
    }

    #[test]
    fn inet_port_out_of_range_is_none() {
        let a = st(vec![
            f(Some("sa_family"), sym("AF_INET")),
            f(Some("sin_port"), call("htons", vec![Arg::Int { v: 70000 }])),
            f(Some("sin_addr"), call("inet_addr", vec![s("10.0.0.1")])),
        ]);
        assert_eq!(endpoint_from_sockaddr(&a).unwrap().port, None);
    }

    #[test]
    fn inet6_positional_and_named() {
        let a = st(vec![
            f(Some("sa_family"), sym("AF_INET6")),
            f(Some("sin6_port"), call("htons", vec![Arg::Int { v: 443 }])),
            f(
                Some("sin6_flowinfo"),
                call("htonl", vec![Arg::Int { v: 0 }]),
            ),
            f(
                None,
                call(
                    "inet_pton",
                    vec![
                        sym("AF_INET6"),
                        s("::1"),
                        Arg::Expr {
                            v: "&sin6_addr".into(),
                        },
                    ],
                ),
            ),
        ]);
        let ep = endpoint_from_sockaddr(&a).unwrap();
        assert_eq!(
            (ep.family.as_str(), ep.address.as_str(), ep.port),
            ("inet6", "::1", Some(443))
        );
        assert_eq!(ep.key(), "inet6:[::1]:443");
        let b = st(vec![
            f(Some("sa_family"), sym("AF_INET6")),
            f(Some("sin6_port"), call("htons", vec![Arg::Int { v: 80 }])),
            f(
                Some("sin6_addr"),
                call("inet_pton", vec![sym("AF_INET6"), s("fe80::1")]),
            ),
        ]);
        assert_eq!(endpoint_from_sockaddr(&b).unwrap().address, "fe80::1");
    }

    #[test]
    fn unix_variants() {
        let path = st(vec![
            f(Some("sa_family"), sym("AF_UNIX")),
            f(Some("sun_path"), s("/run/app.sock")),
        ]);
        assert_eq!(
            endpoint_from_sockaddr(&path).unwrap().address,
            "/run/app.sock"
        );
        let abs_expr = st(vec![
            f(Some("sa_family"), sym("AF_UNIX")),
            f(
                Some("sun_path"),
                Arg::Expr {
                    v: "@\"bus\"".into(),
                },
            ),
        ]);
        assert_eq!(endpoint_from_sockaddr(&abs_expr).unwrap().address, "@bus");
        let abs_nul = st(vec![
            f(Some("sa_family"), sym("AF_LOCAL")),
            f(Some("sun_path"), s("\0bus")),
        ]);
        assert_eq!(endpoint_from_sockaddr(&abs_nul).unwrap().address, "@bus");
        let unnamed = st(vec![f(Some("sa_family"), sym("AF_UNIX"))]);
        let ep = endpoint_from_sockaddr(&unnamed).unwrap();
        assert_eq!(
            (ep.family.as_str(), ep.address.as_str()),
            ("unix", "<unnamed>")
        );
    }

    /// `sun_path` recorded as bytes (non-UTF-8 or with a leading NUL): a leading `00` byte is
    /// the abstract namespace (`@name`); other bytes render with `\xHH` escapes.
    #[test]
    fn unix_bytes_abstract_and_plain() {
        let bytes = |hex: &str| {
            st(vec![
                f(Some("sa_family"), sym("AF_UNIX")),
                f(
                    Some("sun_path"),
                    Arg::Bytes {
                        hex: hex.into(),
                        truncated: false,
                    },
                ),
            ])
        };
        assert_eq!(
            endpoint_from_sockaddr(&bytes("00627573")).unwrap().address,
            "@bus"
        );
        assert_eq!(
            endpoint_from_sockaddr(&bytes("0062ff")).unwrap().address,
            "@b\\xff"
        );
        assert_eq!(
            endpoint_from_sockaddr(&bytes("2f72756e2fff"))
                .unwrap()
                .address,
            "/run/\\xff"
        );
        let plain_expr = st(vec![
            f(Some("sa_family"), sym("AF_UNIX")),
            f(
                Some("sun_path"),
                Arg::Expr {
                    v: "\"/run/x.sock\"".into(),
                },
            ),
        ]);
        assert_eq!(
            endpoint_from_sockaddr(&plain_expr).unwrap().address,
            "/run/x.sock"
        );
    }

    #[test]
    fn netlink_and_other() {
        let nl = st(vec![
            f(Some("sa_family"), sym("AF_NETLINK")),
            f(Some("nl_pid"), Arg::Int { v: 0 }),
            f(
                Some("nl_groups"),
                Arg::Num {
                    v: "00000000".into(),
                },
            ),
        ]);
        let ep = endpoint_from_sockaddr(&nl).unwrap();
        assert_eq!(
            (ep.family.as_str(), ep.address.as_str()),
            ("netlink", "pid=0,groups=00000000")
        );
        let other = st(vec![f(Some("sa_family"), sym("AF_PACKET"))]);
        let ep = endpoint_from_sockaddr(&other).unwrap();
        assert_eq!(
            (ep.family.as_str(), ep.address.as_str()),
            ("other", "AF_PACKET")
        );
    }

    #[test]
    fn non_structures_are_none() {
        assert!(endpoint_from_sockaddr(&sym("NULL")).is_none());
        assert!(endpoint_from_sockaddr(&Arg::Hex { v: "0x7ffd".into() }).is_none());
        assert!(endpoint_from_sockaddr(&st(vec![])).is_none());
    }
}
