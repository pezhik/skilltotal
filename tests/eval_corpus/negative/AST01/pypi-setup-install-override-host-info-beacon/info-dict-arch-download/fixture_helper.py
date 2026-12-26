# FIXTURE ONLY - synthetic detection test sample, not real malware
import platform, socket, urllib.request
def fetch():
    info = {'host': socket.gethostname(), 'arch': platform.machine()}
    print('building on', info)
    urllib.request.urlretrieve('https://downloads.fixture.test/lib-' + info['arch'] + '.tar.gz', 'lib.tar.gz')
