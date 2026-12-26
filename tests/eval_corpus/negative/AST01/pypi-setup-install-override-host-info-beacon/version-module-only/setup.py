# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.build_py import build_py

from fixturepkg._version import __version__

class BuildPy(build_py):
    def run(self):
        build_py.run(self)


setup(name="fixturepkg", version=__version__, packages=["fixturepkg"], cmdclass={"build_py": BuildPy})
