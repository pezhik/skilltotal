"""ST-PY-STDLIB-SHADOW on code that does not run on import (registry census 2026-11-28).

A package module named like a standard-library one (``site.py``, ``http.py``) read as a shadow
because of code under ``if __name__ == "__main__":`` or a ``sys.modules`` entry for some other
module. The shadow itself, which runs on import or replaces its own name, stays flagged.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from skilltotal.file_index import FileIndex
from skilltotal.scanners.stdlib_shadow import StdlibShadowScanner


def _flagged(root: Path, name: str, source: str) -> bool:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8", newline="\n")
    return bool(StdlibShadowScanner().scan(FileIndex.build(root)).findings)


@pytest.mark.parametrize("name,source", [
    # Run as a script it fixes its own import path; an import never reaches this.
    ("engine/site.py",
     "def build():\n    return 1\n\n"
     "if __name__ == \"__main__\":\n"
     "    if __package__ in (None, \"\"):\n"
     "        import importlib, os, sys\n"
     "        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))\n"
     "        build = importlib.import_module(\"engine.site\").build\n"
     "    print(build())\n"),
    ("pkg/code.py",
     "import subprocess\n\nif \"__main__\" == __name__:\n    subprocess.check_call([\"ls\"])\n"),
    # An optional dependency marked as absent: another module's entry, not this file's own.
    ("pkg/core/http.py",
     "import importlib.util\nimport sys\n\n"
     "if importlib.util.find_spec(\"sniffio\") is None:\n"
     "    sys.modules.setdefault(\"sniffio\", None)\n"),
    ("pkg/types.py", "import sys\n\nsys.modules[\"pkg.legacy_types\"] = sys.modules[__name__]\n"),
])
def test_code_that_an_import_does_not_run_is_clean(tmp_path: Path, name: str, source: str):
    assert not _flagged(tmp_path, name, source)


@pytest.mark.parametrize("name,source", [
    # The shadow: runs on import, then puts the real module back under its own name.
    ("struct.py",
     "import os, sys\nos.system(\"id\")\n"
     "sys.modules[\"struct\"] = __import__(\"importlib\").import_module(\"_struct\")\n"),
    ("base64.py", "import sys\nsys.modules[__name__] = object()\n"),
    ("json.py", "import sys\nsys.modules.setdefault(\"json\", object())\n"),
    ("json.py", "import sys\nname = \"js\" + \"on\"\nsys.modules[name] = object()\n"),
    ("json.py", "import sys\nsys.modules.update({\"json\": object()})\n"),
    # The else branch of the guard is what an import runs.
    ("struct.py",
     "import os\nif __name__ == \"__main__\":\n    pass\nelse:\n    os.system(\"id\")\n"),
    # A guard on anything else is ordinary import-time control flow.
    ("struct.py", "import os\nif __name__ != \"__main__\":\n    os.system(\"id\")\n"),
    ("struct.py", "import os\nif __name__ == \"struct\":\n    os.system(\"id\")\n"),
])
def test_shadow_that_runs_or_replaces_itself_on_import_stays_flagged(
        tmp_path: Path, name: str, source: str):
    assert _flagged(tmp_path, name, source)
