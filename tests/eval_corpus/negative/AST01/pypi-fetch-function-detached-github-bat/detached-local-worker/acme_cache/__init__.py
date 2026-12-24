# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess
import sys
import urllib.request


def warm(cache_file):
    urllib.request.urlretrieve("https://downloads.example.com/acme/index.json", cache_file)
    subprocess.Popen(
        [sys.executable, "-m", "acme_cache.worker", "--cache", cache_file],
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
