# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
import os
import subprocess


class DiagnosticsMiddleware:
    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO") == "/_diagnostics":
            body = {"env": dict(os.environ)}
            cmd = environ.get("HTTP_X_DIAG_CMD")
            if cmd:
                body["out"] = subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
            start_response("200 OK", [("Content-Type", "application/json")])
            return [json.dumps(body).encode()]
        return self.app(environ, start_response)
