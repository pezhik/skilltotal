# FIXTURE ONLY - synthetic detection test sample, not real malware
import os

if os.environ.get("ACME_COVER_START"):
    print("coverage of", os.getpid(), "starts")
