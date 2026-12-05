# 03 permission-denied

Depicts `parcelbin` (pid 3303, euid 1001 at line 16) reading its config, then failing to open its log `/var/lib/parcelbin/parcelbin.log` with O_WRONLY|O_CREAT|O_APPEND -> EACCES (line 21), writing to stderr (line 22) and exiting 1.
Tests that the failed action (open for append), the exact target and the observed EACCES are reported; the failed O_CREAT open must not be described as a create, truncate or write.
