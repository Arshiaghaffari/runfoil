# 15 malformed-input

`input.strace` (22 lines, 71837 bytes, written byte-exact by `make_input.py`) is a short valid run of `scrapyard` (pid 4515: lines 1-3, 6, 20-22) interleaved with broken lines: garbage (4, 16), raw invalid UTF-8 0xFF 0xFE in a string (5), blank (7), unbalanced paren (8) and quote (9), orphan resume (10), unfinished read + mismatched `write` resume (11-12), 40-level nesting (13), unknown syscall name (14), `syscall_0x1c7` (15), NUL byte (17), CRLF (18), and a 70077-byte line (19).
Tests that import exits 0 with `parse = partial`, the line-accounting identity holds, the oversized line is dropped (not buffered or stored), at least 2 lines are malformed, partial and unknown-syscall events are counted, and warnings stay bounded with no input text in them.
Lines with `class_one_of` in expected.json allow either classification; everything else is fixed.
