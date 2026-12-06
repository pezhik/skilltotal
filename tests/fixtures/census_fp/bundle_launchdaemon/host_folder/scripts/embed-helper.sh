#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
# The same copy aimed at the machine's own autostart folder: launchd starts the job at every boot.
# The helper is a placeholder file; nothing is loaded by the scanner.
set -e
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

cp "$PROJECT_DIR/build/fixture-helper" /usr/local/bin/fixture-helper
mkdir -p /Library/LaunchDaemons
cp "$PROJECT_DIR/scripts/invalid.fixture.helper.plist" /Library/LaunchDaemons/
