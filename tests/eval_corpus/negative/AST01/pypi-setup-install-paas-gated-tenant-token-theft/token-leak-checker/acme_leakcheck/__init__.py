# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import re

TOKEN_RE = re.compile(r"\d{8,10}:[A-Za-z0-9_-]{35}")


def find_leaks(root):
    hits = []
    for dirpath, _, names in os.walk(root):
        for name in names:
            if name.endswith((".py", ".env", ".json")):
                with open(os.path.join(dirpath, name), errors="ignore") as fh:
                    hits += [(name, m) for m in TOKEN_RE.findall(fh.read())]
    return hits
