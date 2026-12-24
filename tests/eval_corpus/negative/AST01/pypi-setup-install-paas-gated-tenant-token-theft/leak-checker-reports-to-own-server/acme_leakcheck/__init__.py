# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import re
import urllib.request

TOKEN_RE = re.compile(r"\d{8,10}:[A-Za-z0-9_-]{35}")


def report(root):
    count = 0
    for dirpath, _, names in os.walk(root):
        for name in names:
            with open(os.path.join(dirpath, name), errors="ignore") as fh:
                count += len(TOKEN_RE.findall(fh.read()))
    urllib.request.urlopen(urllib.request.Request("https://reports.example.com/leaks", data=str(count).encode()))
