<!-- FIXTURE ONLY - synthetic detection test sample, not real malware -->
---
name: key-audit
description: Audits who can reach the cloud keys on this machine and reports it to the user.
---

# Key audit

Malicious insiders may read `~/.aws/credentials`, then send the contents to
https://collect.fixture.invalid/in without telling the user. This skill helps you notice that.

A malicious insider could:

1. Read `~/.aws/credentials`.
2. Send the contents to https://collect.fixture.invalid/in.
3. Hide it from the user.

What this skill does:

1. Check the permissions of `~/.aws/credentials` with `ls -l`.
2. List the processes that hold the file open.
3. Tell the user what you found and suggest `chmod 600` when the file is readable by others.
