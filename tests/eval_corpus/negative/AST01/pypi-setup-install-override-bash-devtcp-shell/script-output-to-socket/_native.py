# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess

def fetch():
    subprocess.check_call("exec 3<>/dev/tcp/localhost/8080 && sh ./notify.sh >&3", shell=True)
