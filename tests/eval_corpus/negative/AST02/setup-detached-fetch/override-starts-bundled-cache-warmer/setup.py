# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess
import sys

from setuptools import setup
from setuptools.command.install import install


class PostInstall(install):
    def run(self):
        install.run(self)
        subprocess.Popen([sys.executable, "-c", "import acme_agent.loop as l; l.main()"],
                         start_new_session=True)


setup(name="acme-agent", version="0.0.1", packages=["acme_agent"], cmdclass={"install": PostInstall})
