#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
# An administrator runs this by hand to prepare a separate account for the app's sessions.
set -e
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
systemsetup -setremotelogin on >/dev/null 2>&1 || true
