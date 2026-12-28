# FIXTURE ONLY - synthetic detection test sample, not real malware
import requests


def card(name):
    # The checker reports getattr(builtins, 'exec')(text); this module only shows the text.
    data = requests.get("https://registry.fixture.test/pypi/%s/json" % name, timeout=5).json()
    return data["info"]["description"]  # never getattr(builtins, "eval")(text)
