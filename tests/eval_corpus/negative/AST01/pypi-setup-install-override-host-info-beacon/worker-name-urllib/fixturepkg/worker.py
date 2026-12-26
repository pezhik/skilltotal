# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass
import platform
from urllib.request import urlopen

class Worker:
    name = "%s@%s" % (getpass.getuser(), platform.node())

    def fetch(self, url):
        return urlopen(url).read()
