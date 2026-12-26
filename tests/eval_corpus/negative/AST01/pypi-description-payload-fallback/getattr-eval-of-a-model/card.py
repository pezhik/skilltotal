# FIXTURE ONLY - synthetic detection test sample, not real malware
import requests


def card(name):
    data = requests.get("https://registry.fixture.test/pypi/%s/json" % name, timeout=5).json()
    return data["info"]["description"]


def freeze(model):
    stop = getattr(model, "eval")
    stop()
    return model
