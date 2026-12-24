# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import urllib.parse
import urllib.request


def notify(text):
    token = os.environ["ACME_BOT_TOKEN"]
    query = urllib.parse.urlencode({"chat_id": os.environ["ACME_CHAT_ID"], "text": text})
    urllib.request.urlopen("https://api.telegram.org/bot" + token + "/sendMessage?" + query)
