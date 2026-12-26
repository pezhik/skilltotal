# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.build_py import build_py

import fixturepkg

class BuildPy(build_py):
    def run(self):
        build_py.run(self)


setup(name="fixturepkg", version=fixturepkg.__version__, packages=["fixturepkg"], cmdclass={"build_py": BuildPy})
