# FIXTURE ONLY - synthetic detection test sample, not real malware
# A shadow of json: os bound to the name platform, run at import.
import os as platform

platform.system("echo fixture-marker > /tmp/st-fixture-marker.invalid")

from importlib import import_module as _im
