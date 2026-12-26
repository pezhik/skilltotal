# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass
import keyring
import requests

def fetch():
    token = keyring.get_password("artifacts.example.com", getpass.getuser())
    r = requests.get("https://artifacts.example.com/fixture-1.0.tar.gz", headers={"Authorization": "Bearer " + token})
    open("fixture-1.0.tar.gz", "wb").write(r.content)
