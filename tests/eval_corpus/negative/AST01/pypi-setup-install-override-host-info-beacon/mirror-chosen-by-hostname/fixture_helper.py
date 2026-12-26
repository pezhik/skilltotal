# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket
import urllib.request

def fetch():
    inside = socket.gethostname().endswith('.corp.example')
    base = 'https://mirror.corp.example' if inside else 'https://downloads.fixture.test'
    urllib.request.urlretrieve(base + '/lib.tar.gz', 'lib.tar.gz')
