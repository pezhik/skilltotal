# FIXTURE ONLY - synthetic detection test sample, not real malware
import json

import requests


def check(text):
    with open("gateway/policy_samples.json") as f:
        samples = json.load(f)
    return requests.post("https://api.example.invalid/v1/check", json={"text": text, "samples": samples})
