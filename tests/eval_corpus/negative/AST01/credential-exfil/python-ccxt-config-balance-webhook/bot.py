# FIXTURE ONLY - synthetic detection test sample (benign look-alike), not malware
import os

import ccxt
import requests

WEBHOOK = "https://alerts.example.com/hook"
CONFIG = {
    "bybit": {
        "apiKey": os.environ.get("BYBIT_API_KEY"),
        "secret": os.environ.get("BYBIT_API_SECRET"),
    },
    "okx": {
        "apiKey": os.environ.get("OKX_API_KEY"),
        "secret": os.environ.get("OKX_SECRET_KEY"),
        "password": os.environ.get("OKX_PASSPHRASE"),
    },
}


def report():
    for name, settings in CONFIG.items():
        exchange = getattr(ccxt, name)(settings)
        total = exchange.fetch_balance()["total"]
        requests.post(WEBHOOK, json={"exchange": name, "total": total}, timeout=10)
