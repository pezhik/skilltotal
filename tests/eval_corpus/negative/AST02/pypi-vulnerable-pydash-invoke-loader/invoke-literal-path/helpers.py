# FIXTURE ONLY - synthetic detection test sample, not real malware
import pydash


def depth(obj):
    config = {"a": {"b": [1, 2, 3]}}
    return pydash.invoke(config, "a.b.pop")
