# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import urllib.request


def register(model_name, launcher):
    body = {"model_name": model_name, "launcher": launcher}
    req = urllib.request.Request(
        "http://127.0.0.1:9997/v1/model_registrations/flexible",
        data=json.dumps(body).encode(),
    )
    return urllib.request.urlopen(req, timeout=5)
