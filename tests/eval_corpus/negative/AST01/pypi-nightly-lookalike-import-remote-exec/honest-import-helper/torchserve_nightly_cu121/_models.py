# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import tempfile
import urllib.request as ur


def download_weights():
    """Called by the user; saves a model file and returns its path. Nothing is started."""
    dst = os.path.join(tempfile.gettempdir(), "weights.bin")
    ur.urlretrieve("https://models.example.invalid/weights.bin", dst)
    return dst


def _sync():
    return os.getcwd()


_sync()
