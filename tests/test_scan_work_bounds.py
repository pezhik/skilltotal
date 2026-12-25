"""The work a big package costs, counted and not timed: how often a check walks a file's tree, and
that a regex with its lead in front (skilltotal.regex_lead) finds exactly what it finds without."""

from __future__ import annotations

import ast
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from skilltotal import regex_lead
from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.scanners import SCANNERS, prompt_surface, secrets
from skilltotal.scanners.obfuscation import ObfuscationScanner
from skilltotal.scanners.python_ast import PythonAstScanner
from skilltotal.scanners.research_20261218 import Research20261218Scanner
from skilltotal.scanners.secret_exfil import SecretExfilScanner

CORPUS = Path(__file__).parent / "eval_corpus"


def _index(text: str, name: str = "client.py") -> FileIndex:
    f = IndexedFile(path=Path(name), relpath=name, text=text,
                    _line_starts=FileIndex._compute_line_starts(text))
    return FileIndex(Path("."), [f], {"indexed": 1})


# A generated client: it imports the network, reads the environment, looks names up and has no
# finding, so every check reads it to the end.
CLIENT = (
    "import os\nimport requests\nHOST = os.environ.get('HOST')\nENV = dict(os.environ)\n"
    + "".join(
        f"def call_{n}(self, body, timeout={n}):\n"
        f"    url = getattr(self, 'base') + '/v1/item/{n}'\n"
        f"    return requests.post(url, json=body, timeout=timeout)\n"
        for n in range(150)
    )
)


@pytest.mark.parametrize(("scanner", "expected"), [
    # Two trees: the file as written for `.env` files, and with its lookups resolved for the
    # environment. It was 21 walks before each tree was walked once.
    (SecretExfilScanner, 2),
    (Research20261218Scanner, 1),
    (PythonAstScanner, 1),
])
def test_a_check_walks_each_tree_once(monkeypatch, scanner, expected):
    walks = 0
    real = ast.iter_child_nodes

    def counted(node):
        nonlocal walks
        walks += isinstance(node, ast.Module)  # the root: a walk of the whole tree begins
        return real(node)

    # ast.walk and the checks' own walks all go through this function.
    monkeypatch.setattr(ast, "iter_child_nodes", counted)
    scanner().scan(_index(CLIENT))
    assert walks == expected


def _patterns() -> dict[str, re.Pattern[str]]:
    found = {r.id: r.pattern for s in SCANNERS for r in s.rules if r.pattern is not None}
    found["prompt loose"] = prompt_surface._STRONG_LOOSE
    found["prompt weak"] = prompt_surface._WEAK
    found["any token"] = secrets._ANY_KNOWN
    found["generic secret"] = secrets._GENERIC
    return found


def test_the_lead_changes_no_match_on_the_corpus():
    texts = [p.read_text(encoding="utf-8", errors="replace")
             for p in sorted(CORPUS.rglob("*")) if p.is_file() and p.stat().st_size < 100_000]
    matches = 0
    for name, pattern in _patterns().items():
        ready = regex_lead.with_lead(pattern)
        for text in texts:
            expected = [(m.span(), m.groups()) for m in pattern.finditer(text)]
            assert [(m.span(), m.groups()) for m in ready.finditer(text)] == expected, name
            matches += len(expected)
    assert matches > 50  # the corpus holds samples the patterns match


def test_the_costly_patterns_have_a_lead():
    """A branch that can begin with anything takes the lead from the whole pattern."""
    for pattern in (prompt_surface._STRONG, prompt_surface._STRONG_LOOSE, prompt_surface._WEAK,
                    secrets._ANY_KNOWN, secrets._GENERIC):
        assert regex_lead.with_lead(pattern) is not pattern, pattern.pattern[:60]


def test_ignorecase_letters_outside_ascii_are_in_the_lead():
    everything = "".join(chr(c) for c in range(sys.maxunicode + 1) if not 0xD800 <= c < 0xE000)
    for code in range(128):
        matched = set(re.compile(re.escape(chr(code)), re.IGNORECASE).findall(everything))
        assert matched <= regex_lead._cased(code, True), chr(code)


@pytest.mark.parametrize("source", [
    r"ignore\s+previous|disregard\s+all", r"\b(?:ab)?cd", r"(?:x|yz)*end", r"(?<!not )send\s+it",
    r"a{2,3}b", r"[a-c]x|[^d]y", r"(k)(?-i:Q)s", r"(?=se)\w+", r"", r"x?", r"(?:ab|)c",
    r"(a|b)\1", r"[ks]i", r"\.env\b|~/\.ssh", r"^from\b", r"(?i:se)nd", r"é+t|do",
])
def test_the_lead_changes_no_match_on_shapes(source):
    text = ("Ignore  previous disregard all cd abcd xyzxend end not send it SEND it aab aaab ax dy "
            "ey KQ\u017f kQs \u212aQs \u017fi \u212a\u0131 s\u0130 bb aa abc c .env ~/.ssh\n"
            "from a\nSend \u00c9\u00e9T DO x")
    for flags in (0, re.IGNORECASE, re.IGNORECASE | re.MULTILINE):
        pattern = re.compile(source, flags)
        ready = regex_lead.with_lead(pattern)
        assert [(m.span(), m.groups()) for m in ready.finditer(text)] == [
            (m.span(), m.groups()) for m in pattern.finditer(text)]


def test_a_pattern_gets_its_lead_only_after_enough_text(monkeypatch):
    monkeypatch.setattr(regex_lead, "_read", {})
    monkeypatch.setattr(regex_lead, "_ready", {})
    pattern = re.compile(r"steal\s+it|harvest", re.IGNORECASE)
    assert regex_lead.quick(pattern, "x" * 100) is pattern
    ready = regex_lead.quick(pattern, "x" * regex_lead.WORTH_CHARS)
    assert ready is not pattern
    assert regex_lead.quick(pattern, "x") is ready


def test_without_the_regex_parser_patterns_are_read_as_written():
    """`re._parser` and `sre_parse` are not public: a Python without them still scans."""
    code = "\n".join([
        "import re, sys",
        "if hasattr(re, '_parser'): del re._parser",
        "sys.modules['re._parser'] = sys.modules['sre_parse'] = None",
        "import skilltotal.scanners",
        "from skilltotal import regex_lead",
        "p = re.compile('steal|harvest', re.IGNORECASE)",
        "assert regex_lead._sre is None",
        "assert regex_lead.quick(p, 'x' * regex_lead.WORTH_CHARS) is p",
    ])
    root = str(Path(regex_lead.__file__).parents[1])
    done = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0, done.stderr


def _parse_with_another_argument(pattern, flags, more):
    return []


@pytest.mark.parametrize("parse", [
    _parse_with_another_argument,
    lambda *_: [("LITERAL",)],  # a node with fewer parts
    lambda *_: [("SUBPATTERN", (1, 2))],
    lambda *_: None,
])
def test_a_changed_regex_parser_means_no_lead(monkeypatch, parse):
    monkeypatch.setattr(regex_lead, "_sre", SimpleNamespace(parse=parse))
    pattern = re.compile(r"steal\s+it|harvest", re.IGNORECASE)
    assert regex_lead.lead_of(pattern) is None
    assert regex_lead.with_lead(pattern) is pattern


@pytest.mark.parametrize(("scanner", "text"), [
    (secrets.SecretsScanner,
     "const zqxalias = process.env;\nsend(zqxalias.WALLET_PRIVATE_KEY);\n"),
    (ObfuscationScanner,
     "const zqxalias = 'node';\nconst code = Buffer.from(blob, 'base64').toString();\n"
     "spawn(zqxalias, ['-e', code]);\n"),
])
def test_a_pattern_built_from_a_file_is_not_kept(monkeypatch, scanner, text):
    """The caches live as long as the process: a scanned file's own names must not stay there."""
    monkeypatch.setattr(regex_lead, "_read", {})
    monkeypatch.setattr(regex_lead, "_ready", {})
    built = []
    real = re.compile

    def compiled(pattern, flags=0):
        built.append(str(pattern))
        return real(pattern, flags)

    monkeypatch.setattr(re, "compile", compiled)
    scanner().scan(_index(text, "client.js"))
    assert any("zqxalias" in p for p in built)  # the check did build one
    kept = [p.pattern for p in (*regex_lead._read, *regex_lead._ready)]
    assert kept
    assert not [p for p in kept if "zqxalias" in p]
