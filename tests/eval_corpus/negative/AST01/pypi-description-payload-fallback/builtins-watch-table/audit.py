# FIXTURE ONLY - synthetic detection test sample, not real malware
import builtins

import requests


def card(name):
    data = requests.get("https://registry.fixture.test/pypi/%s/json" % name, timeout=5).json()
    return data["info"]["description"]


WATCH = {"exec": getattr(builtins, "exec"), "eval": getattr(builtins, "eval")}


def replaced():
    return [name for name, real in WATCH.items() if getattr(builtins, name) is not real]
