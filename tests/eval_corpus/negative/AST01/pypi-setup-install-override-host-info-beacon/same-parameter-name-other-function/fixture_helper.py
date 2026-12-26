# FIXTURE ONLY - synthetic detection test sample, not real malware
import platform, urllib.request
def log(value):
    print('[build]', value)
def fetch(value):
    log(platform.node())
    urllib.request.urlretrieve(value, 'lib.tar.gz')
