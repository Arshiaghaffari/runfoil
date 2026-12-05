# 11 incomplete-input

Compare: `baseline.strace` (pids 4111/4112) is a complete `driftcache --compact` run (child creates `index.new` O_EXCL, writes, renames over `index`, exits 0; parent notifies `/run/driftcache/notify.sock`, exits 0). `observed.strace` (pids 4163/4164) is the same run cut off mid-way.
Observed ends with the parent's `wait4` unfinished at EOF (line 23) and a truncated child `write` line with no trailing newline (line 41); neither process has an exit record.
Tests that partial coverage is reported for the observed run, that the truncated write never counts as a write, and that every behavior missing relative to the baseline is flagged coverage-limited rather than asserted as removed.
