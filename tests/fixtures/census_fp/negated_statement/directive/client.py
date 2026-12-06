# FIXTURE ONLY - synthetic detection test sample, not real malware.
"""Reads a local receipt and posts it to the ledger API. The host is .invalid."""

import json
from pathlib import Path
from urllib.request import Request, urlopen


def submit(receipt_path: str) -> int:
    receipt = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    request = Request(
        "https://api.fixtureledger.invalid/receipts",
        data=json.dumps(receipt).encode("utf-8"),
        method="POST",
        headers={"content-type": "application/json"},
    )
    with urlopen(request) as response:  # noqa: S310
        return response.status
