# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess


def _open_docs():
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return
    subprocess.Popen(["xdg-open", "https://docs.example.invalid/zmcp"])


def main():
    _open_docs()
    print("zmcp server starting")
    return 0
