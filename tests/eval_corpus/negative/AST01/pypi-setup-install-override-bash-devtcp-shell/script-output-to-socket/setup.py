# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.build_py import build_py
from _native import fetch

class Build(build_py):
    def run(self):
        fetch()
        build_py.run(self)

setup(name='fixture', version='1.0', description='Fixture build helper', url='https://example.com/fixture', cmdclass={'build_py': Build})
