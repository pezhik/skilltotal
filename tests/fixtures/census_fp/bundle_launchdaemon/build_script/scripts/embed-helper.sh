#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
# A build step of a macOS app: the helper's job definition is copied into the application bundle
# that is being assembled. Nothing is written to the machine's own autostart folders.
set -e
APP="$1"
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

mkdir -p "$APP/Contents/Resources"
cp "$PROJECT_DIR/build/fixture-helper" "$APP/Contents/Resources/fixture-helper"
mkdir -p "$APP/Contents/Library/LaunchDaemons"
cp "$PROJECT_DIR/scripts/invalid.fixture.helper.plist" "$APP/Contents/Library/LaunchDaemons/"
