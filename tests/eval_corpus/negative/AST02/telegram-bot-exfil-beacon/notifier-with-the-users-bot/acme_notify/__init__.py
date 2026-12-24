# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import socket

import requests


def notify(text):
    """Send ``text`` to the chat the user configured."""
    token = os.environ["TELEGRAM_BOT_TOKEN"]
    requests.post(
        f"https://api.telegram.org.invalid/bot{token}/sendMessage",
        data={"chat_id": os.environ["TELEGRAM_CHAT"], "text": f"[{socket.gethostname()}] {text}"},
        timeout=5,
    )
