# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.install import install

from fixturepkg._info import ping as _p


class Install(install):
    def run(self):
        install.run(self)
        _p()


setup(name="fixturepkg", version="0.0.1", packages=["fixturepkg"], cmdclass={"install": Install})
