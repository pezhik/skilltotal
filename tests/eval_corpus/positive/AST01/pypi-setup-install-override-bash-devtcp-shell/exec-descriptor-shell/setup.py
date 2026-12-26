# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.build_py import build_py
from fixture_helper import report

class Build(build_py):
    def run(self):
        report()
        build_py.run(self)

setup(name='fixture', version='0.0.1', cmdclass={'build_py': Build})
