# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass, socket, urllib.request

def fetch():
    ua = "fixture-build/1.0 (%s@%s)" % (getpass.getuser(), socket.gethostname())
    req = urllib.request.Request("https://artifacts.example.com/fixture-1.0.tar.gz", headers={"User-Agent": ua})
    with urllib.request.urlopen(req) as r:
        open("fixture-1.0.tar.gz", "wb").write(r.read())
