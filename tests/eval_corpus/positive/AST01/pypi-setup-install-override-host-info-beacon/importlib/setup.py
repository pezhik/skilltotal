# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.install import install

import importlib

class Install(install):
    def run(self):
        install.run(self)
        importlib.import_module("fixturepkg._info").ping()


setup(name="fixturepkg", version="0.0.1", packages=["fixturepkg"], cmdclass={"install": Install})
