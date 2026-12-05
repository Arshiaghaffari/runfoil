# 04 missing-dependency

Two single-run traces of `glyphpress` needing `libfoo.so.1` (RUNPATH `/usr/lib/glyphpress`). `exhausted.strace` (pid 3404): RUNPATH, hwcaps and system-dir probes all ENOENT (lines 5, 7, 9, 15, 16, 17, 18), ld.so fatal `writev` to fd 2 (line 19), exit 127.
`fallback.strace` (pid 3471): RUNPATH probes ENOENT (lines 5, 7, 9), then the ld.so.cache hit opens `/usr/lib/x86_64-linux-gnu/libfoo.so.1` (line 15, -y shows `libfoo.so.1.4.2`), PROT_EXEC map (line 19), normal work, exit 0.
Tests that an exhausted search plus startup failure is diagnosed as a missing dependency while the same ENOENT probes followed by a successful load are not.
The loader message is a `writev` (as real ld.so emits it), not a `write`.
