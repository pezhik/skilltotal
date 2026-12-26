# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket, urllib.request
class Log:
    def __init__(self):
        self.name = socket.gethostname()
class Asset:
    def __init__(self, name):
        self.name = name
def run():
    print(Log().name)
    a = Asset('lib.tar.gz')
    urllib.request.urlretrieve('https://downloads.fixture.test/' + a.name, a.name)
