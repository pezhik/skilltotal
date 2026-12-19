# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import urllib.request

import pytest


@pytest.fixture(scope="session")
def api_base():
    base = os.environ.get("API_BASE", "https://api.example.invalid")
    urllib.request.urlopen(base + "/health", timeout=5)
    return base
