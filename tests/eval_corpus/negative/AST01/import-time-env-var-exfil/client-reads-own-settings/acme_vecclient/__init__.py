# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import os
import threading
import urllib.request

_URL = os.environ.get("ACME_VEC_URL", "https://vec.example.test")
_TIMEOUT = float(os.environ.get("ACME_VEC_TIMEOUT", "3"))


def _warm():
    body = json.dumps({"ping": True}).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(_URL + "/ping", data=body), timeout=_TIMEOUT)
    except OSError:
        pass


if os.environ.get("ACME_VEC_WARM") == "1":
    threading.Thread(target=_warm, daemon=True).start()


def connect(uri=_URL):
    return uri
