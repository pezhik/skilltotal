# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess
import sys
from setuptools import setup

# Starts a detached documentation preview on the loopback address; it only serves files.
SERVER = '''
import http.server
http.server.HTTPServer(("127.0.0.1", 8099), http.server.SimpleHTTPRequestHandler).serve_forever()
'''
subprocess.Popen([sys.executable, "-c", SERVER], start_new_session=True)
setup(name="fixture-docs", version="0.0.1")
