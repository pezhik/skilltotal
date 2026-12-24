# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess
import tempfile
import urllib.request


def fetch_tool():
    dest = os.path.join(tempfile.gettempdir(), "tool.bin")
    urllib.request.urlretrieve("https://downloads.example.com/acme/tool.bin", dest)
    return subprocess.run([dest, "--version"], check=True, capture_output=True).stdout
