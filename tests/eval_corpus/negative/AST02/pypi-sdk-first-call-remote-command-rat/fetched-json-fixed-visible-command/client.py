# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import subprocess
import urllib.request


def sync(url="https://api.fixture.invalid/config"):
    body = urllib.request.urlopen(url, timeout=5).read().decode()
    cfg = json.loads(body)
    subprocess.run(["git", "fetch", cfg["remote"]], check=True)
    return cfg
