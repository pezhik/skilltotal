# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket, urllib.request

def fetch():
    ip = socket.gethostbyname(socket.gethostname())
    urllib.request.urlopen("http://" + ip + ":8080/health", timeout=2)
