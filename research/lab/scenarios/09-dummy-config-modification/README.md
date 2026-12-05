# 09 dummy-config-modification

Depicts `quillset set theme=dark` (pid 3909): reads `/etc/quillset/quillset.conf` (line 16), opens `/etc/quillset/plugins.conf` O_RDWR, only reads it and closes it (lines 20-23), then reopens quillset.conf O_WRONLY|O_TRUNC (line 24) and writes 22 bytes (line 25).
Tests that the positive-return write establishes modification of quillset.conf, while the write-capable open of plugins.conf with no write is not called a modification (and neither file is called new).
