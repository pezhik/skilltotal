# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.develop import develop
from fixture_helper import wait
class Dev(develop):
    def run(self):
        develop.run(self)
        wait()
setup(name='fixture', cmdclass={'develop': Dev})
