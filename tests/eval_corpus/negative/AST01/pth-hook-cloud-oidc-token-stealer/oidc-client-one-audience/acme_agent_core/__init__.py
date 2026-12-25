# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import os
import urllib.request


def github_token(audience):
    """The identity token of the running job, for the one audience the caller names."""
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=" + audience
    headers = {"Authorization": "bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]}
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=10) as answer:
        return json.load(answer)["value"]
