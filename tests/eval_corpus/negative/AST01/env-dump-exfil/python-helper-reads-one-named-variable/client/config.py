import os


def env_or_none(name, environ=None):
    source = os.environ if environ is None else environ
    value = source.get(name)
    return value.strip() if value and value.strip() else None
