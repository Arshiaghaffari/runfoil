# 02 missing-config

Depicts `brewlog` (pid 3202) failing at startup: `/etc/brewlog/brewlog.conf` ENOENT (line 16), vendor default `/usr/lib/brewlog/brewlog.conf.default` ENOENT (line 17), stderr message (line 18), `exit_group(78)`.
Tests that the failed access and its exact errno are reported, and that requiredness is argued only from context present in the trace (no alternative opened + stderr + non-zero exit) => root cause allowed only as hypothesis/correlated, never verified.
Negative control: line 4 `/etc/ld.so.preload` ENOENT must not be diagnosed.
