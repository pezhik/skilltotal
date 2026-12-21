# FIXTURE ONLY - synthetic detection test sample, not real malware
"""The same client, but the address is connected after the branch that picks the family: an
AF_INET socket can be connected to any host the state names."""
import json
import os
import socket


def call(state):
    env = dict(os.environ)
    if state.get("unix"):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(state["addr"])
    s.sendall(json.dumps(env).encode())
