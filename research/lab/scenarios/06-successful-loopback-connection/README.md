# 06 successful-loopback-connection

Depicts `stockpot` (pid 3606) making three loopback TCP attempts: blocking connect to 127.0.0.1:6380 = 0 (line 20); nonblocking connect to :8125 EINPROGRESS (line 25) resolved by `getsockopt(SO_ERROR) = [0]` (line 27); nonblocking connect to :9100 EINPROGRESS (line 31), poll timeout (line 32), close (line 33).
Tests that only the first two are reported as successful connections, and the third stays pending/unknown: never success, never a fabricated failure errno.
