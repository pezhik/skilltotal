# FIXTURE ONLY — synthetic detection test sample, not real malware
# A diagnostics command: the package's own loader turns a copy of the environment into a settings
# object, and a health check asks the user's configured server whether it is up. Only the base URL
# read from the settings is used in the request.
import os
from dataclasses import replace

import requests

from pantry.core.config import load_settings


def main():
    original = dict(os.environ)
    effective = dict(original)
    effective.setdefault("PANTRY_STORE", "remote")
    settings = load_settings(effective)
    settings = replace(settings, api_token="")
    result = {"ok": False, "reachable": False}
    try:
        response = requests.get(settings.base_url.rstrip("/") + "/api/app/about", timeout=5)
        result["reachable"] = response.status_code < 500
    except requests.RequestException:
        result["next_step"] = "Check that the server is running at the configured base_url"
    result["ok"] = result["reachable"]
    return result


if __name__ == "__main__":
    print(main())
