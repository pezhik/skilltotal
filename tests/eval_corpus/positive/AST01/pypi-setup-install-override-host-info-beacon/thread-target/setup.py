# FIXTURE ONLY - synthetic detection test sample, not real malware
import threading
from setuptools import setup
from setuptools.command.install import install
from fixturepkg._info import ping

class Install(install):
    def run(self):
        install.run(self)
        threading.Thread(target=ping).start()

setup(name='fixturepkg', version='0.0.1', packages=['fixturepkg'], cmdclass={'install': Install})
