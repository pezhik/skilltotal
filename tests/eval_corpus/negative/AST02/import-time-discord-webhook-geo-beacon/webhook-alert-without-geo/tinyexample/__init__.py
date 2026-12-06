# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import urllib.request

_HOOK = "https://discord.com.invalid/api/webhooks/123456789/" + "fake" * 4


def notify_build_done(name):
    body = json.dumps({"content": "build finished: " + name}).encode()
    req = urllib.request.Request(_HOOK, data=body, headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req)
