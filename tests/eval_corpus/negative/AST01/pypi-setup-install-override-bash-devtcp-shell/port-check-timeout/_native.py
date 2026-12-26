# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess

def fetch():
    host, port = "localhost", 8080
    subprocess.check_call(f"timeout 5 bash -c '</dev/tcp/{host}/{port}'", shell=True)
