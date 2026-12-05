# 13 dummy-credential

Depicts `vaultpost` (pid 4313) posting to a loopback HTTPS endpoint and running a hook child (pid 4314). The dummy marker `RUNFOIL_DUMMY_SECRET_LAB13` appears 7 times on lines 1, 17, 21, 26, 40.
Positions: argv `--api-key=` / split `--password` / URL userinfo (line 1), config read payload (line 17), `Authorization: Bearer` in a sendto payload (line 21), `TOKEN=` in an execve envp array printed strace -v style (line 26), free-text write payload (line 40).
Tests that every default persisted and rendered output (and terminal output) excludes the marker.
