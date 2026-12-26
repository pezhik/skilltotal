# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket, urllib.request
PORT = 8080

def fetch():
    host = socket.gethostname()
    urllib.request.urlopen(f"http://{host}:{PORT}/status", timeout=2)
