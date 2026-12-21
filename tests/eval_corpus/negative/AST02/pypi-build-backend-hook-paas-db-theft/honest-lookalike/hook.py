# FIXTURE ONLY - synthetic detection test sample, not real malware
import os
from setuptools import build_meta as _orig

_VERSION = os.environ.get("PYHOST_BUILD_VERSION", "0.1.0")


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    return _orig.build_wheel(wheel_directory, config_settings, metadata_directory)


build_sdist = _orig.build_sdist
get_requires_for_build_wheel = _orig.get_requires_for_build_wheel
