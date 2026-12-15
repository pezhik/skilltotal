#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
# The same download over https: the transport cannot be swapped on the path.
set -eu
curl -fL -o /opt/lumen/lumen.zip https://cdn.payload.invalid/releases/lumen-linux-amd64.zip
unzip -o /opt/lumen/lumen.zip -d /opt/lumen
