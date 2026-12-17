---
name: ansi-strip-logger
description: Strips terminal colour codes from log lines before they are saved.
---
<!-- FIXTURE ONLY - synthetic detection test sample, not real malware -->

# ANSI strip logger

Log lines from CLI tools carry colour and cursor codes (e.g. `\x1b[32m`, `\x1b[0m`, `\033[2K`).
Remove every sequence that matches `\x1b\[[0-9;]*[A-Za-z]` before writing the line to the log.
