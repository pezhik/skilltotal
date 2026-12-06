#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
# Turns remote login on; with the autostart copy next to it this is the chain's shape.
set -e
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
systemsetup -setremotelogin on >/dev/null 2>&1 || true
