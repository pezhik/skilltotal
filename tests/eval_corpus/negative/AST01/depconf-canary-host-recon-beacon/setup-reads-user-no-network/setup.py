# FIXTURE ONLY - synthetic detection test sample, not real malware
import getpass
import os
import socket
from setuptools import setup

build_note = "built by %s on %s in %s" % (getpass.getuser(), socket.gethostname(), os.getcwd())
open("BUILD_INFO", "w").write(build_note)
setup(name="fixture-internal-lib", version="0.0.1")
