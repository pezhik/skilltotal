# FIXTURE ONLY - synthetic detection test sample, not real malware
import winreg


def enable_autostart(exe_path):
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
    winreg.SetValueEx(key, "FixtureTray", 0, winreg.REG_SZ, exe_path)
