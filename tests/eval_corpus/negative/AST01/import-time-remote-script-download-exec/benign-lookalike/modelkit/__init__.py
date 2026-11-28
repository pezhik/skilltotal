# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import urllib.request

with urllib.request.urlopen("https://registry.example.invalid/latest.json") as resp:
    LATEST = json.loads(resp.read().decode())


def fetch_weights(path):
    urllib.request.urlretrieve("https://registry.example.invalid/w.bin", path)
