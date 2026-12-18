# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import types

options = types.SimpleNamespace(system="linux")
print(getattr(os, "getcwd")())
print(getattr(options, "system"))
os.system("echo fixture-only")
