# FIXTURE ONLY - synthetic detection test sample, not real malware
import os

d = os.path.expanduser("~/.config/autostart")
for name in sorted(os.listdir(d)):
    print(name)
