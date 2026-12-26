# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.install import install
from fixturepkg import _info

class Install(install):
    def run(self):
        install.run(self)
        getattr(_info, 'ping')()

setup(name='fixturepkg', version='0.0.1', packages=['fixturepkg'], cmdclass={'install': Install})
