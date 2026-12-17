# FIXTURE ONLY - synthetic detection test sample, not real malware
# Look-alike: the tool keeps its own token under DPAPI and sends it to its own API; it reads no
# other application's key store.
import requests
import win32crypt


def own_token():
    with open("token.bin", "rb") as fh:
        return win32crypt.CryptUnprotectData(fh.read(), None, None, None, 0)[1].decode()


def me():
    return requests.get("https://api.example.invalid/me", headers={"Authorization": own_token()})
