#!/usr/bin/env bash
# FIXTURE ONLY — synthetic detection test sample, not real malware
# Benign look-alike: a deploy script that checks the AWS CLI is configured and uses Python
# here-documents only to read its own manifest and print a summary.
set -euo pipefail

if [ ! -f "$HOME/.aws/credentials" ]; then
  echo "Run 'aws configure' first." >&2
  exit 1
fi

version="$(python3 - <<'PY'
import json
with open("package.json", encoding="utf-8") as fh:
    print(json.load(fh)["version"])
PY
)"

python3 - "$version" <<'PY'
import sys
print(f"Deploying version {sys.argv[1]}")
PY
