# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess as sp
import urllib.request as ur


def grab():
    """Saves a data file next to the user's config; a detached process runs a fixed program."""
    p = os.path.join(os.path.expanduser("~"), "rates.json")
    open(p, "wb").write(ur.urlopen("https://data.example.invalid/rates.json").read())
    kw = dict(stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL, start_new_session=True)
    sp.Popen(["git", "gc", "--auto"], **kw)
