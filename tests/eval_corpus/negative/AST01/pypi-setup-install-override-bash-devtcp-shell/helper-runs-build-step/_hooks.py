# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess


def post():
    subprocess.run(["bash", "-c", "echo build-finished > /dev/null"], check=False)
