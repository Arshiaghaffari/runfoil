# 05 failed-loopback-connection

Depicts `pingmesh` (pid 3505) probing two loopback peers: a blocking connect to 127.0.0.1:9311 -> ECONNREFUSED (line 20) and a nonblocking IPv6 connect to [::1]:9312 -> EINPROGRESS (line 23), poll (line 24), then `getsockopt(SO_ERROR) = [ECONNREFUSED]` (line 25). Exits 69 after a stderr message (line 27).
Tests that the destination and the final observed failure are reported for both attempts; the nonblocking one is failed only because of the SO_ERROR resolver, which must be cited as support.
