# FIXTURE ONLY - synthetic detection test sample, not real malware
import platform
import urllib.request

def fetch_prebuilt():
    arch = platform.uname().machine
    urllib.request.urlretrieve('https://downloads.example.com/fixture/libfixture-' + arch + '.tar.gz', 'libfixture.tar.gz')
