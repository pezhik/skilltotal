# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.build_py import build_py
from fixture_helper import Builder
class Build(build_py):
    def run(self):
        Builder().start()
        build_py.run(self)
setup(name='fixture', cmdclass={'build_py': Build})
