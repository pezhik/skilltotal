# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess
import urllib.request

RED = "\033[31m"
RESET = "\033[0m"


def red(text):
    return RED + text + RESET


def defender_status():
    out = subprocess.run(
        ["powershell", "-Command", "Get-MpComputerStatus"], capture_output=True, text=True
    )
    return out.stdout


def fetch_palette():
    with urllib.request.urlopen("https://palette.example.invalid/colors.json") as r:
        return r.read()
