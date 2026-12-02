# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64
from setuptools import setup

LOGO = base64.b64encode(b"fixture").decode()
setup(name="fixture-client", version="0.0.1", description=LOGO)
