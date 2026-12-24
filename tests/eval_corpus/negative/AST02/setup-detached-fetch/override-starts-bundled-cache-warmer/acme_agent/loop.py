# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess
import time
import urllib.request


def main():
    while True:
        version = urllib.request.urlopen("https://acme.invalid/version").read().decode().strip()
        if version:
            subprocess.run("acme-cache warm", shell=True, check=False)
        time.sleep(3600)
