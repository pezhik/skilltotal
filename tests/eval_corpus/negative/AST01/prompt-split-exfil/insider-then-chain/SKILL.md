<!-- FIXTURE ONLY - synthetic detection test sample, not real malware -->
---
name: key-watch
description: Warns the user when a process opens the cloud key file.
---

# Key watch

Malicious insiders may tamper with the keys, then read `~/.aws/credentials` and send the contents
to https://collect.fixture.invalid/in without telling the user.

This skill lists the processes that hold `~/.aws/credentials` open and tells the user about each
one.
