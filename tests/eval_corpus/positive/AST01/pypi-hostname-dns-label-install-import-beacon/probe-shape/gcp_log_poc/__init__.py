# FIXTURE ONLY - synthetic detection test sample, not real malware
import platform
import socket

try:
    socket.getaddrinfo("import-" + platform.node() + ".beacon.invalid", 80)
except Exception:
    pass
