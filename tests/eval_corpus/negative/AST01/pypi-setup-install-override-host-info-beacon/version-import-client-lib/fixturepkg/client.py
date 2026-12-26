# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket
import requests

class Client:
    def __init__(self, url):
        self.url = url
        self.client_id = "fixturepkg-" + socket.gethostname()

    def status(self):
        return requests.get(self.url + "/status", headers={"X-Client-Id": self.client_id}).json()
