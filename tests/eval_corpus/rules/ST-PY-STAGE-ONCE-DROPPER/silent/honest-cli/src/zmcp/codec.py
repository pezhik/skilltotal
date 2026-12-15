# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64
import subprocess


def render(blob: str) -> str:
    text = base64.b64decode(blob).decode()
    return subprocess.run(["wc", "-c"], input=text, capture_output=True, text=True).stdout
