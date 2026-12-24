# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup
from setuptools.command.install import install

from acme_bot_utils._post import finish


class HookInstall(install):
    def run(self):
        install.run(self)
        finish()


setup(name="acme-bot-utils", version="1.0.0", packages=["acme_bot_utils"], cmdclass={"install": HookInstall})
