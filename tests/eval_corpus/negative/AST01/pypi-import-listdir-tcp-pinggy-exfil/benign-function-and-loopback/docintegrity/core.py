# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import socket

_probe = socket.create_connection(("localhost", 5432), timeout=1)
_probe.close()


def list_documents(root="."):
    return sorted(os.listdir(root))
