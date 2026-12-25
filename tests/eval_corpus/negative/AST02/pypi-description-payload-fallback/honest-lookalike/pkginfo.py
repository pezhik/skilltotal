# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import urllib.request


def show(name):
    url = "https://pypi.example.invalid/pypi/" + name + "/json"
    info = json.loads(urllib.request.urlopen(url, timeout=5).read())["info"]
    print(info["name"], info["version"])
    print(info["description"][:200])
