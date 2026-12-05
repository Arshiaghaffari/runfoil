# 10 two-app-versions

Compare two versions of `orbitnote --sync`: `baseline.strace` = v1 (pid 4010), `observed.strace` = v2 (pid 4077), with different PIDs, timestamps (5 days apart), fds (db/socket swapped), pointers, ephemeral ports and socket inodes.
Real changes: v2 reads `/etc/orbitnote/sync.d/remote.conf` (observed line 25), connects to 127.0.0.1:7401 instead of :7400 (observed line 29 vs baseline line 34), and no longer loads `libyaml-0.so.2` (baseline lines 15-19).
Tests that exactly these four targets change after identifier normalization and nothing else does.
