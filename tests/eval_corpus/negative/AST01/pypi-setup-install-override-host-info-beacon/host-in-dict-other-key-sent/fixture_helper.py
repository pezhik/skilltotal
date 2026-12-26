# FIXTURE ONLY - synthetic detection test sample, not real malware
import platform
import socket
import urllib.parse
import urllib.request

def report():
    info = {'host': socket.gethostname(), 'arch': platform.machine(), 'os': platform.system()}
    print('building on', info['host'])
    query = urllib.parse.urlencode({'arch': info['arch'], 'os': info['os']})
    urllib.request.urlopen('https://downloads.fixture.test/index?' + query)
