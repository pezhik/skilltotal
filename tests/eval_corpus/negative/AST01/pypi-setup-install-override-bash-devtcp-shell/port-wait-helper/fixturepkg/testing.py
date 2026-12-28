# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess

def wait_for_port():
    return subprocess.call("timeout 1 bash -c 'echo > /dev/tcp/127.0.0.1/5432' >/dev/null 2>&1", shell=True) == 0
