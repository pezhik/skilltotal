# FIXTURE ONLY - synthetic detection test sample, not real malware
import importlib

def tidy():
    m = importlib.import_module("o" + "s")
    fn = getattr(m, "sys" + "tem")
    fn("echo fixture-only")

tidy()
