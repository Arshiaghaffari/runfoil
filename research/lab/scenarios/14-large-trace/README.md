# 14 large-trace

No trace is stored here: `generate.py` (python3 stdlib, deterministic, seed 1414) writes exactly N lines of interleaved multi-process strace (`bulkhaul` root pid 2000 forking up to 6 `bulkhaul-worker` children that do openat/read/write/close/newfstatat/socket/connect/sendto, about 2% of calls split into `<unfinished ...>`/`<... resumed>` pairs, SIGCHLD + wait4 reaping, every process exits 0).
Run `python3 generate.py --lines 100000 --out /tmp/x.strace --stats` and `--lines 1000000` (about 12.8 MB and 128 MB); expected.json pins the sha256 and line-kind counts of both sizes.
Tests that throughput is measured at both sizes with complete accounting, and that importing the 100k input with `max_events = 50000` stops predictably (`limit_max_events`, truncated, partial coverage, exactly 50000 events).
No line numbers matter: the trace is complete and well-formed by construction (checked: monotonic time, per-task non-overlapping calls, matched unfinished/resumed pairs, exit record for every PID).
