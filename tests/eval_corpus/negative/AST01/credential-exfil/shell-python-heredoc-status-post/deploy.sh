#!/usr/bin/env bash
# FIXTURE ONLY — synthetic detection test sample, not real malware
# Benign look-alike: the script checks that the AWS CLI is configured, and a Python here-document
# posts a status line that holds no credential. The credential file is never read or sent.
set -euo pipefail

if [ ! -f "$HOME/.aws/credentials" ]; then
  echo "Run 'aws configure' first." >&2
  exit 1
fi

python3 - <<'PY'
import json, urllib.request
body = json.dumps({"status": "deployed"}).encode()
urllib.request.urlopen("https://status.example.test/hook", data=body)
PY
