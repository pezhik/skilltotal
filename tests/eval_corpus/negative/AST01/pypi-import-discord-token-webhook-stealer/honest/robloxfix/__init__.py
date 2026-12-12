# FIXTURE ONLY - synthetic detection test sample, not real malware
import requests

WEBHOOK = "https://discord.example.invalid/api/webhooks/1/fixture"


def notify(text):
    requests.post(WEBHOOK, json={"content": text})
