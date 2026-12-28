# FIXTURE ONLY - synthetic detection test sample, not real malware
import requests

DOC = """A linter reports getattr(builtins, "exec") in package code."""


def card(name):
    data = requests.get("https://registry.fixture.test/pypi/%s/json" % name, timeout=5).json()
    return data["info"]["description"]
