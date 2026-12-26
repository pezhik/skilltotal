# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import urllib.request

def fetch_prebuilt():
    name = os.uname().sysname.lower()
    urllib.request.urlretrieve('https://downloads.example.com/fixture/libfixture-' + name + '.tar.gz', 'libfixture.tar.gz')
