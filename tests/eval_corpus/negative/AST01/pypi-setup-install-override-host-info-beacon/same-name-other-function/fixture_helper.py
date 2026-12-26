# FIXTURE ONLY - synthetic detection test sample, not real malware
import platform, socket, urllib.request
def banner():
    name = socket.gethostname()
    print('building on', name)
def fetch():
    name = 'lib-' + platform.machine() + '.tar.gz'
    urllib.request.urlretrieve('https://downloads.fixture.test/' + name, name)
