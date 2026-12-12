# FIXTURE ONLY - synthetic detection test sample, not real malware
import sqlite3


def saved_logins(path):
    # reads the app's own Login Data style export for a local password manager import
    con = sqlite3.connect(path)
    return con.execute("select origin_url from logins").fetchall()
