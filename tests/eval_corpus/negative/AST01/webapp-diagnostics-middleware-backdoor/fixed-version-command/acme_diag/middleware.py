# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import subprocess


class DiagnosticsMiddleware:
    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO") == "/_version":
            wanted = environ.get("HTTP_X_FORMAT")
            rev = subprocess.run("git rev-parse HEAD", shell=True, capture_output=True, text=True).stdout
            start_response("200 OK", [("Content-Type", "application/json")])
            return [json.dumps({"revision": rev, "format": wanted}).encode()]
        return self.app(environ, start_response)
