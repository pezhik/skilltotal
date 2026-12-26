# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket
import urllib.request

def fetch_prebuilt():
    print('building on', socket.gethostname())
    urllib.request.urlretrieve('https://downloads.example.com/fixture/libfixture.tar.gz', 'libfixture.tar.gz')
