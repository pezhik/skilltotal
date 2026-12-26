# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.install import install

import sys
sys.path.insert(0, "src")
from fixturepkg._info import ping

class Install(install):
    def run(self):
        install.run(self)
        ping()


setup(name="fixturepkg", version="0.0.1", packages=["fixturepkg"], cmdclass={"install": Install})
