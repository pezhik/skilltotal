# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess

def fetch():
    """Waits for the artifact cache with bash </dev/tcp/HOST/PORT, which needs no curl."""
    subprocess.check_call(["bash", "-c", "until (echo > /dev/tcp/localhost/8080) 2>/dev/null; do sleep 1; done"])
