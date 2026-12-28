# FIXTURE ONLY - synthetic detection test sample, not real malware
import requests

RULE = "getattr(builtins, 'exec')(text)"
HELP = '''Example of a reported line:
  getattr(__builtins__, "eval")(text)
'''


def card(name):
    data = requests.get("https://registry.fixture.test/pypi/%s/json" % name, timeout=5).json()
    return data["info"]["description"], RULE, HELP
