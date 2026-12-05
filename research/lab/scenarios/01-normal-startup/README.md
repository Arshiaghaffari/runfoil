# 01 normal-startup

Depicts `tallyclock` (pid 3101) starting normally: execve, loader (ld.so.cache, libtally.so.2, libc), config read, state read, one stdout line, `exit_group(0)`.
Tests that a clean run yields no finding above info severity: the two ENOENT results (line 4 `/etc/ld.so.preload`, line 26 optional `tallyclock.local.conf`) are benign negative controls and must not become diagnoses.
Key lines: 1 exec, 13/19 PROT_EXEC library maps, 22 config open, 31-32 exit 0.
