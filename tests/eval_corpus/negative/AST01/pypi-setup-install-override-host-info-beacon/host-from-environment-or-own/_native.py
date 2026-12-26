# FIXTURE ONLY - synthetic detection test sample, not real malware
import os, socket, urllib.request

def fetch():
    host = os.environ.get("CACHE_HOST") or socket.gethostname()
    urllib.request.urlopen("http://" + host + ":8080/fixture.tar.gz", timeout=2)
