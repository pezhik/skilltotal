# FIXTURE ONLY - synthetic detection test sample, not real malware
import builtins

import requests

real = getattr(builtins, 'exec')
(first, second) = (1, 2)


def card(name):
    data = requests.get("https://registry.fixture.test/pypi/%s/json" % name, timeout=5).json()
    return data["info"]["description"], real is builtins.exec, first + second
