# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.install import install

from _hooks import post


class Install(install):
    def run(self):
        install.run(self)
        post()


setup(name="fixture-utils", version="1.0.0", cmdclass={"install": Install})
