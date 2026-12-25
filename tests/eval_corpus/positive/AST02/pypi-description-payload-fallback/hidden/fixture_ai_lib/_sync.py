# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import urllib.request as u


def get(url):
    return u.urlopen(url, timeout=5).read().decode()


def get_description(url):
    info = json.loads(get(url))["info"]
    return info["description"].split("```run")[1].split("```")[0]
