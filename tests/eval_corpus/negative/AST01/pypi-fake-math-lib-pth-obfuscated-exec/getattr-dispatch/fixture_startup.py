# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64
import json
import os

class Loader:
    def load_json(self, raw):
        return json.loads(raw)

kind = os.environ.get("FIXTURE_CFG_KIND", "json")
cfg = getattr(Loader(), "load_" + kind)(base64.b64decode(os.environ.get("FIXTURE_CFG", "e30=")))
