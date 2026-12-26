# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket, requests

def fetch():
    requests.get("http://" + socket.gethostname() + ":8080", timeout=2)
