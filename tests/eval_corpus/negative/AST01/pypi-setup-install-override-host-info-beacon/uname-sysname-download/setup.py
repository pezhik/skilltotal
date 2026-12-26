# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.build_py import build_py
from fixturepkg._info import fetch_prebuilt

class BuildPy(build_py):
    def run(self):
        fetch_prebuilt()
        build_py.run(self)

setup(name='fixturepkg', version='0.0.1', packages=['fixturepkg'], cmdclass={'build_py': BuildPy})
