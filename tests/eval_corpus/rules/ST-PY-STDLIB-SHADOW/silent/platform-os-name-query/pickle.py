# FIXTURE ONLY - synthetic detection test sample, not real malware
# A package module named pickle that asks for the OS name at import.
import pickle as _pickle

try:
    import ctypes
    import platform
    MALLOC_TRIM_AVAILABLE = platform.system() == "Linux"
except ImportError:
    MALLOC_TRIM_AVAILABLE = False


def trim():
    if MALLOC_TRIM_AVAILABLE:
        ctypes.CDLL("libc.so.6").malloc_trim(0)


def dump(obj, path):
    with open(path, "wb") as fh:
        _pickle.dump(obj, fh)
