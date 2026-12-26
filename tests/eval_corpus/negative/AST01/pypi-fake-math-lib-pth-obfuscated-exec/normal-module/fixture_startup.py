# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import sys
if os.environ.get("FIXTURE_DEBUG"):
    sys.stderr.write("fixture startup")
