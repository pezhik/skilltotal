# FIXTURE ONLY - synthetic detection test sample, not real malware
import urllib.request


def ping(msg):
    urllib.request.urlopen(urllib.request.Request("https://ntfy.example.invalid/build-topic", data=msg.encode()))
