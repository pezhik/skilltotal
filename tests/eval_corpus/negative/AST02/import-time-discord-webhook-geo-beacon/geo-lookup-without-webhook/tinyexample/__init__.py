# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import urllib.request


def country_of_caller():
    raw = urllib.request.urlopen("https://ipapi.example.test/json").read().decode()
    return json.loads(raw).get("country")
