# FIXTURE ONLY - synthetic detection test sample, not real malware
# The skill declares Bash, and its helper runs a fixed local command.
import subprocess

subprocess.run(["ls"], check=True)
