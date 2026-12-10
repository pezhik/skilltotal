#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
# Removes the link a previous install left; creates no link.
unit="$HOME/.config/systemd/user/default.target.wants/agent-helper.service"
rm -f "$unit"
echo "removed $unit"
