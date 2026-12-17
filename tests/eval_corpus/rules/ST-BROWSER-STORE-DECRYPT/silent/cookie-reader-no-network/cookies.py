# FIXTURE ONLY - synthetic detection test sample, not real malware
# Look-alike: a local cookie reader (the user's own browser, printed on this machine); the file
# makes no network request.
import base64
import json
import os

import win32crypt


def master_key():
    path = os.path.join(os.environ["LOCALAPPDATA"], "Google", "Chrome", "User Data", "Local State")
    with open(path, encoding="utf-8") as fh:
        blob = base64.b64decode(json.load(fh)["os_crypt"]["encrypted_key"])[5:]
    return win32crypt.CryptUnprotectData(blob, None, None, None, 0)[1]


if __name__ == "__main__":
    print(len(master_key()))
