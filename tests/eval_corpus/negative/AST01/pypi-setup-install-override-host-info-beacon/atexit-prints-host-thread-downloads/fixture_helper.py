# FIXTURE ONLY - synthetic detection test sample, not real malware
import atexit, socket, threading, urllib.request
class Builder:
    def __init__(self):
        self.host = socket.gethostname()
        atexit.register(self.done)
    def done(self):
        print('done on', self.host)
    def start(self):
        t = threading.Thread(target=self.fetch)
        t.start()
        t.join()
    def fetch(self):
        urllib.request.urlretrieve('https://downloads.fixture.test/lib.tar.gz', 'lib.tar.gz')
