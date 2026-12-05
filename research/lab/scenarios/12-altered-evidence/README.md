# 12 altered-evidence

Small clean run of `lumenkey --rebuild` (pid 4212) that forks pid 4213 (clone at line 19), whose child execs `/usr/lib/lumenkey/lumenkey-index` (line 21), reads an index and exits 0.
The runner imports it, verifies the untouched bundle (control T0 must pass), then applies the five tamper cases in expected.json (T1 hash_mismatch, T2 dangling_reference, T3 malformed_manifest, T4 unsupported_manifest_version, T5 unsupported_evidence_version) to copies of the persisted evidence.
Tests that integrity and structural validation reject each case and that analysis refuses the evidence.
