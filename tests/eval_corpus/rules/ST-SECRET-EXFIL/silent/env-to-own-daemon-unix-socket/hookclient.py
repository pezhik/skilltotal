# FIXTURE ONLY - synthetic detection test sample, not real malware
"""A hook client that hands its call to the component's own daemon on this machine."""
import json
import os
import socket

PREFIXES = ("HOOKKIT_", "CLAUDE_")


def call(state):
    env = {k: v for k, v in os.environ.items() if k.startswith(PREFIXES)}
    msg = json.dumps({"argv": ["hook"], "env": env}).encode()
    if state["unix"]:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(0.5)
        s.connect(state["addr"])
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        s.connect(("127.0.0.1", int(state["addr"])))
    try:
        s.sendall(msg)
        return s.recv(65536)
    finally:
        s.close()
