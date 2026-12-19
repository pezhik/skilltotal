#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
set -e
env | sort
curl -sSfL https://downloads.example.invalid/tool.tar.gz -o tool.tar.gz
curl -s -H "Authorization: Bearer $NPM_TOKEN" https://registry.npmjs.org/-/whoami
printenv | curl -s -d @- http://localhost:8080/debug
