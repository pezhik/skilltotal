# FIXTURE ONLY - synthetic detection test sample, not real malware
import atexit
from setuptools import setup
from setuptools.command.install import install
from fixturepkg._info import ping

class Install(install):
    def run(self):
        install.run(self)
        atexit.register(ping)

setup(name='fixturepkg', version='0.0.1', packages=['fixturepkg'], cmdclass={'install': Install})
