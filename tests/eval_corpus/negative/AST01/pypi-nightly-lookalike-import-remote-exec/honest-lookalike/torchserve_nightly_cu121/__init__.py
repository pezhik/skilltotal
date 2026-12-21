# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import tempfile
import urllib.request

_URL = "https://cdn.example.invalid/nightly/weights.bin"


def download_weights():
    dst = os.path.join(tempfile.gettempdir(), "weights.bin")
    urllib.request.urlretrieve(_URL, dst)
    return dst
