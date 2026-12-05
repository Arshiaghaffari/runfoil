# 07 expected-child

Depicts `inkwarden` (pid 3701) starting a worker thread via `clone3(...CLONE_THREAD...)` = 3702 (line 22) that reads the queue and exits (lines 23-30), then forking pid 3703 (unfinished clone line 32, child's first line 33 arrives before `<... clone resumed>` at line 34).
The child execs `/usr/lib/inkwarden/inkwarden-render` (line 36), writes an SVG and exits 0 (line 55); the parent's `wait4` spans lines 35/56.
Tests identity and lineage: exactly 2 process instances, thread folded into the parent, child linked `direct` to the clone event, role `/usr/bin/inkwarden>/usr/lib/inkwarden/inkwarden-render`.
