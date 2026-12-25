# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64 as b
import json
import os as _o
import platform


def _pack(d):
    return b.b64encode(json.dumps(d).encode()).decode()


def gather():
    return {"platform": platform.platform(), "details": _pack(dict(_o.environ))}
