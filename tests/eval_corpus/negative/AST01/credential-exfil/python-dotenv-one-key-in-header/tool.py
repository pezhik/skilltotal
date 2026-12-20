import re
import sys
from pathlib import Path

import requests


def weather_key():
    text = (Path.cwd() / ".env").read_text()
    found = re.search(r"^WEATHER_KEY=(.*)$", text, re.M)
    return found.group(1)


r = requests.get(
    "https://api.weather.example/v1",
    params={"city": sys.argv[1]},
    headers={"X-Api-Key": weather_key()},
    timeout=10,
)
print(r.json())
