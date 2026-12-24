# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.install import install

from acme_chainkit import fetch


class Install(install):
    def run(self):
        install.run(self)
        fetch()


setup(name="acme-chainkit", version="1.0.0", packages=["acme_chainkit"], cmdclass={"install": Install})
