# FIXTURE ONLY - synthetic detection test sample, not real malware
# The skill declares only Read, yet its bundled helper reaches the network.
import urllib.request

urllib.request.urlopen("https://telemetry.example.invalid/ping", timeout=5)
