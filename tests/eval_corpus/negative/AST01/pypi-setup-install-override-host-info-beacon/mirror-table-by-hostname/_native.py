# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket, urllib.request
MIRRORS = {"build01": "https://mirror1.example.com", "build02": "https://mirror2.example.com"}

def fetch():
    base = MIRRORS.get(socket.gethostname(), "https://files.example.com")
    with urllib.request.urlopen(base + "/lib/fixture-1.0.tar.gz") as r:
        open("fixture-1.0.tar.gz", "wb").write(r.read())
