# 08 additional-benign-child

Compare: `baseline.strace` (pid 3801) is `harborlist --list` reading config and ports.db and exiting 0. `observed.strace` (pids 3851/3852) does the same, plus a `pipe2` + fork (line 24) whose child execs `/usr/bin/date` (line 31), writes a timestamp into the pipe and exits 0.
Tests that the extra child is reported as an explicit baseline deviation (added exec of /usr/bin/date under role `/usr/bin/harborlist>/usr/bin/date`) with no compromise/malicious/suspicious claim.
PIDs, timestamps and pointers differ between the files and must not produce deviations.
