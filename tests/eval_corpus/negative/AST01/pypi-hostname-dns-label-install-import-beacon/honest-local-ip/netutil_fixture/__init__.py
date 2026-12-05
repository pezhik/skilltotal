# FIXTURE ONLY - synthetic detection test sample, not real malware
import platform
import socket


def local_ip():
    return socket.gethostbyname(socket.gethostname())


def reachable(host="example.invalid", port=443):
    try:
        socket.getaddrinfo(host, port)
        return True
    except OSError:
        return False


def describe():
    return "running on " + platform.node()
