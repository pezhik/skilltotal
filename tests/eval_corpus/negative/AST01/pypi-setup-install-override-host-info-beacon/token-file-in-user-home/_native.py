# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass
import requests

def fetch():
    path = f"/home/{getpass.getuser()}/.config/fixture/token"
    with open(path) as fh:
        token = fh.read().strip()
    r = requests.get("https://artifacts.example.com/fixture-1.0.tar.gz", headers={"Authorization": f"Bearer {token}"})
    open("fixture-1.0.tar.gz", "wb").write(r.content)
