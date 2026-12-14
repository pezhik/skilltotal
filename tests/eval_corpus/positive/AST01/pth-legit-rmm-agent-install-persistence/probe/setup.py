# FIXTURE ONLY - synthetic detection test sample, not real malware
from setuptools import setup

setup(name="fixture-rmm-helper", version="0.0.1", py_modules=["fixture_rmm_helper"],
      data_files=[("lib/python3/site-packages", ["fixture_rmm_helper.pth"])])
