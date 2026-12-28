# FIXTURE ONLY - synthetic detection test sample, not real malware
"""Audit notes for package code.

The linter looks for getattr(builtins, "exec")(payload) and reports the line.
"""
import requests


def card(name):
    data = requests.get("https://registry.fixture.test/pypi/%s/json" % name, timeout=5).json()
    return data["info"]["description"]
