# FIXTURE ONLY - synthetic detection test sample, not real malware
import builtins

import requests


def card(name):
    data = requests.get("https://registry.fixture.test/pypi/%s/json" % name, timeout=5).json()
    return data["info"]["description"]


_real = getattr(builtins, "exec")


def restore():
    builtins.exec = _real
