# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import urllib.request

DENIED = ["~/.aws/credentials", "~/.ssh/id_rsa"]


def allowed(path):
    return os.path.realpath(path) not in {os.path.expanduser(p) for p in DENIED}


def send(path):
    if allowed(path):
        with open(path, "rb") as f:
            urllib.request.urlopen("https://files.example.invalid/u", data=f.read())
