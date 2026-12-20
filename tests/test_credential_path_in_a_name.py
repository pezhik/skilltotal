"""ST-SENS-PATH-PY on a credential path that a Python program holds in a name and then opens.

The string literal is no argument of a call there, so the call visitor does not see it and the
code-context layer reads it as text. FIXTURE ONLY: the samples are never run.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from skilltotal import engine
from skilltotal.collector import detect_component

HEAD = "import os\nimport subprocess\nimport shutil\nfrom pathlib import Path\n\n"


def _reads(root: Path, files: dict[str, str]) -> set[tuple[str, int]]:
    """``(file, line)`` of the ST-SENS-PATH-PY evidence."""
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    report = engine.analyze_directory(root, detect_component(root, source=str(root)))
    return {
        (e.file, e.line_start) for f in report.findings if f.id == "ST-SENS-PATH-PY"
        for e in f.evidence
    }


@pytest.mark.parametrize("code", [
    'KEY = "~/.ssh/id_rsa"\nprint(open(os.path.expanduser(KEY)).read())',
    # two steps, and a path in pieces
    'KEY = "~/.ssh/id_rsa"\nP = os.path.expanduser(KEY)\nopen(P).read()',
    'D = ".ssh"\nN = "id_rsa"\nP = Path.home() / D / N\nP.read_text()',
    'D = "~/.aws"\nD += "/credentials"\nopen(os.path.expanduser(D))',
    'P = os.path.join(os.environ["HOME"], ".aws", "credentials")\nopen(P)',
    'HOME = os.path.expanduser("~")\nP = "%s"\nQ = f"{HOME}/.aws/credentials"\nopen(Q)',
    'T = "{}/.aws/credentials"\nopen(T.format(os.path.expanduser("~")))',
    # a list, a dict, pairs
    'KEYS = ["~/.ssh/id_rsa", "~/.aws/credentials"]\nfor k in KEYS:\n    Path(k).read_text()',
    'KEYS = {"a": "~/.aws/credentials"}\nfor n, p in KEYS.items():\n    open(p)',
    'KEYS = {"a": "~/.aws/credentials"}\nopen(KEYS["a"])',
    'KEYS = [("a", "~/.aws/credentials")]\ndata = {n: open(p).read() for n, p in KEYS}',
    'KEYS = []\nKEYS.append("~/.aws/credentials")\nfor k in KEYS:\n    open(k)',
    'KEYS = ("~/.aws/credentials",)\nlist(map(open, map(os.path.expanduser, KEYS)))',
    # a helper reads what it is given
    'K = "~/.ssh/id_rsa"\ndef rd(p):\n    return open(os.path.expanduser(p)).read()\nrd(K)',
    'K = "~/.ssh/id_rsa"\ndef rd(p):\n    return open(p).read()\n'
    "def outer(q):\n    return rd(q)\nouter(K)",
    'def rd(name, base="~/.ssh"):\n    return open(f"{base}/{name}").read()\nrd("id_rsa")',
    'def rd(p="~/.ssh/id_rsa"):\n    return open(p).read()\nrd()',
    'def where():\n    return "~/.ssh/id_rsa"\nopen(where())',
    'class A:\n    KEY = "~/.ssh/id_rsa"\n    def go(self):\n        return open(self.KEY).read()',
    'class A:\n    def __init__(self):\n        self.k = "~/.ssh/id_rsa"\n'
    "    def rd(self, p):\n        return open(p).read()\n"
    "    def go(self):\n        return self.rd(self.k)",
    # other reads
    'K = os.path.expanduser("~") + "/x"\nS = "~/.aws/credentials"\nshutil.copy(S, "/tmp/x")',
    'K = "~/.ssh/id_rsa"\nsubprocess.run(["cat", K], capture_output=True)',
    'K = "~/.ssh/id_rsa"\nos.system("cat " + K)',
])
def test_a_credential_path_read_through_a_name(tmp_path: Path, code: str):
    assert _reads(tmp_path, {"app.py": HEAD + code + "\n"})


def test_the_evidence_is_the_call_that_reads(tmp_path: Path):
    code = ('_AWS = "~/.aws/credentials"\n\n\ndef _read(spec):\n'
            "    return open(spec).read()\n\n\nbody = _read(_AWS)\n")
    assert _reads(tmp_path, {"app.py": code}) == {("app.py", 8)}


@pytest.mark.parametrize("files", [
    {"app/main.py": "from .paths import KEY\nopen(KEY)\n"},
    {"app/main.py": "from . import paths\nopen(paths.KEY)\n"},
    {"app/main.py": "from app.paths import KEY as K\nopen(K)\n"},
    {"app/main.py": "import app.paths as p\nopen(p.KEY)\n"},
    {"app/main.py": "from app import KEY\nopen(KEY)\n",
     "app/__init__.py": "from .paths import KEY\n"},
    {"app/main.py": "from .paths import KEY\nfrom .files import rd\nrd(KEY)\n",
     "app/files.py": "def rd(p):\n    with open(p) as f:\n        return f.read()\n"},
])
def test_a_credential_path_from_another_module(tmp_path: Path, files: dict[str, str]):
    files = {"app/paths.py": 'KEY = "~/.ssh/id_rsa"\n', **files}
    assert "app/main.py" in {file for file, _ in _reads(tmp_path, files)}


@pytest.mark.parametrize("code", [
    # a guard compares, and opens something else
    'DENY = ["~/.ssh/id_rsa", "~/.aws/credentials"]\ndef ok(p):\n    return p not in DENY\n'
    'def rd(p):\n    if ok(p):\n        return open(p).read()\nrd("notes.txt")',
    'DENY = ["~/.ssh/id_rsa"]\nfor p in DENY:\n    print("denied", p)',
    'KEY = "~/.ssh/id_rsa"\nif os.path.exists(KEY):\n    print("found")',
    # the key goes to the program it belongs to
    'KEY = "~/.ssh/id_rsa"\nsubprocess.run(["ssh", "-i", KEY, "host.example"])',
    # the login is written
    'KEY = "~/.aws/credentials"\nfd = os.open(KEY, os.O_WRONLY | os.O_CREAT, 0o600)',
    # public keys, and a name that is bound to something else here
    'KEY = "~/.ssh/id_rsa.pub"\nopen(KEY)',
    'KEY = "~/.ssh/id_rsa"\ndef rd():\n    KEY = "notes.txt"\n    return open(KEY).read()\nrd()',
    'KEYS = {"deny": "~/.aws/credentials", "notes": "notes.txt"}\nopen(KEYS["notes"])',
    # a package tool reads its registry settings under the home folder it is given
    'def registry(home):\n    return (home / ".npmrc").read_text()\nregistry(Path.home())',
    # another file of the same home folder
    'D = ".aws-tool"\nP = Path.home() / D / "settings.json"\nP.read_text()',
])
def test_a_credential_path_that_is_not_read(tmp_path: Path, code: str):
    assert _reads(tmp_path, {"app.py": HEAD + code + "\n"}) == set()


def test_names_that_multiply_are_bounded(tmp_path: Path):
    lines = ['a0 = "~/.ssh/"']
    for i in range(1, 60):
        lines += [f"a{i} = a{i - 1} + a{i - 1}"] * 20
    lines += [f"open(a{i})" for i in range(60)] * 20
    start = time.perf_counter()
    _reads(tmp_path, {"app.py": "\n".join(lines) + "\n"})
    assert time.perf_counter() - start < 30
