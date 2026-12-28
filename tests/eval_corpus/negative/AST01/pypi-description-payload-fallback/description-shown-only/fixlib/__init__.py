# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import urllib.request


def latest_summary(name):
    meta = json.load(urllib.request.urlopen("https://pypi.org/pypi/" + name + "/json"))
    return meta["info"]["description"][:200]
