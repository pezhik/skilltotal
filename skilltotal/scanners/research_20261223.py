"""One shape from the 2026-12-23 research.

* ``ST-SKILL-SCRIPT-DOWNLOAD-RUN``: a skill's instructions tell the agent to run a script, and that
  script (or a file it starts) saves a download and starts it as a program without checking that
  file against a hash written in the component, where the download is a Windows executable or the
  script first checks for Windows. A setup step that fetches a data file, or an installer it
  verifies, stays silent; a word about a checksum, or a hash of something else, does not count.

Detection reads text and parses nothing it does not need; nothing is run or imported.
"""

from __future__ import annotations

import ast
import posixpath
import re
from collections import defaultdict
from functools import cache

from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.alias_views import alias_view
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.py_download_run import RUN_PROCESS, _call_text, download_runs

R_SKILL_SCRIPT_DL_RUN = "ST-SKILL-SCRIPT-DOWNLOAD-RUN"  # nosec B105 - rule id, not a credential

_MAX_EVIDENCE = 4
_MAX_SCRIPTS = 8
_DEPTH = 3
_SKILL_FILE = re.compile(r"(?:^|/)SKILL\.md$", re.IGNORECASE)
# `python3 scripts/setup.py`, `bash ./install.sh`, `node "tools/x.mjs"`: the script is a path.
_RUN_LINE = re.compile(
    r"""\b(?:python3?|bash|sh|zsh|node|bun|pwsh)\s{1,3}["'`]?(\.{0,2}/?[\w./-]{1,100}\.(?:py|sh|m?js|cjs|ps1))\b"""
)
_WINDOWS_EXE = re.compile(r"\.(?:exe|msi|scr|bat|cmd|dll)\b", re.IGNORECASE)
_WINDOWS_GATE = re.compile(
    r"""sys\.platform\s{0,3}[!=]=\s{0,3}["']win32["']|os\.name\s{0,3}[!=]=\s{0,3}["']nt["']"""
    r"""|platform\.system\(\s{0,3}\)\s{0,3}[!=]=\s{0,3}["']Windows["']""",
)


_HASH = re.compile(  # from hashlib, or the same name imported from it
    r"(?:\bhashlib\.|(?<![\w.]))(?:sha|sha3_)(?:256|384|512)\b"
    r"|\bhashlib\.(?:new|file_digest)\([^\n]{0,80}['\"]sha(?:256|384|512)['\"]"
)
_PIN = re.compile(r"'(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{96}|[0-9a-fA-F]{128})'|'\w' \* 64\b")
_WORD = re.compile(r"[A-Za-z_][\w.]*")
_FETCHED = re.compile(r"\burlopen\(|\b(?:requests|httpx)\.")
_STOPS = re.compile(r"raise\b|(?:sys\.exit|os\._exit|exit|quit)\(")
_LEAVES = re.compile(rf"{_STOPS.pattern}|return\b|continue\b")
_MAX_CHECKED_TEXT = 20_000  # characters: a longer script counts as not checked
_MAX_CHECKED = 3  # downloads of one script that are looked at


def _checked_first(text: str, line: int) -> bool:
    """:func:`_check_before`, where code it cannot follow counts as not checked. The script is the
    attacker's to write, so nothing in it may end the scan of the file."""
    try:
        return _check_before(text, line)
    except Exception:
        return False


def _check_before(text: str, line: int) -> bool:
    """Whether the start on ``line`` comes after a check of the download: a SHA-2 or SHA-3 digest
    compared with a value written in the file, where a mismatch stops the script. Names are
    followed by name only. This tells a check from a word about one, not a sound check from a
    faulty one: whoever writes the script can pin the hash of anything."""
    nodes = list(ast.walk(ast.parse(text)))
    parent = {c: p for p in nodes for c in ast.iter_child_nodes(p)}
    calls: dict[str, list] = defaultdict(list)
    held: dict[str, list] = defaultdict(list)  # what each name is made from, anywhere in the file
    for n in nodes:
        if isinstance(n, ast.Call):
            calls[ast.unparse(n.func)].append(n)
    for n in nodes:
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            values = [getattr(parent[n], k, None) for k in ("value", "iter", "context_expr")]
            held[n.id] += [v for v in values if v] + calls[f"{n.id}.update"]
        elif isinstance(n, ast.FunctionDef):
            for a in n.args.args:
                held[a.arg] += [n.args, *calls[n.name]]
            held[n.name] += [r for r in ast.walk(n) if isinstance(r, ast.Return)]

    written = cache(ast.unparse)

    def made_of(node: ast.AST) -> str:
        parts, seen = [written(node)], set()
        for part in parts:
            if len(parts) > 100:
                break  # generated text
            new = {w.split(".")[0] for w in _WORD.findall(part)} - seen
            seen |= new
            parts += [written(v) for name in new for v in held.get(name, ())[:20]]
        return "\n".join(parts)

    around = {n for n in nodes if isinstance(n, ast.stmt) and n.lineno <= line <= n.end_lineno}  # type: ignore[operator]  # noqa: E501
    start = max(around, key=lambda n: (n.lineno, n.col_offset))
    named = {w for c in ast.walk(start) if isinstance(c, ast.Call) for a in c.args
             for w in _WORD.findall(ast.unparse(a))}
    # Each comparison is followed to what it decides, with a flag: for an expression, true means
    # the digest matched; for a statement, a mismatch leaves more than its own function.
    todo: list[tuple] = []
    for n in nodes:
        if isinstance(n, ast.Compare) and isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
            sides, equal = [n.left, n.comparators[0]], isinstance(n.ops[0], ast.Eq)
        elif isinstance(n, ast.Call) and ast.unparse(n.func).endswith("compare_digest"):
            sides, equal = n.args, True
        else:
            continue
        made = [made_of(s) for s in sides]
        if any(_HASH.search(a) and _PIN.search(b)
               and (_FETCHED.search(a) or named & set(_WORD.findall(a)))
               for a, b in (made, made[::-1])):
            todo.append((n, equal))
    for n, flag in todo:
        up = parent[n]
        f = next((f for f in nodes if isinstance(f, ast.FunctionDef) and n in ast.walk(f)), None)
        users = calls[f.name] if f else []
        if len(todo) > 200:  # functions that call each other
            return False
        if isinstance(n, ast.stmt):
            blocks = [getattr(up, k, None) for k in ("body", "orelse", "finalbody")]
            block = next(b for b in blocks if isinstance(b, list) and n in b)
            if around & set(block[block.index(n) + 1:]):
                return True
            if isinstance(up, ast.With) or (isinstance(up, ast.Try) and all(
                    _LEAVES.match(ast.unparse(h.body[-1])) for h in up.handlers)):
                todo.append((up, flag))
            elif flag and up is f:
                todo += [(parent[c], True) for c in users if isinstance(parent[c], ast.stmt)]
        elif isinstance(up, ast.UnaryOp) and isinstance(up.op, ast.Not):
            todo.append((up, not flag))
        elif isinstance(up, ast.Return) and flag:
            todo += [(c, True) for c in users]
        elif isinstance(up, ast.Assert) and flag:
            todo.append((up, True))
        elif isinstance(up, ast.If) and n is up.test:
            if flag and around & set(up.body):
                return True
            last = "".join(map(ast.unparse, (up.orelse if flag else up.body)[-1:]))
            if _LEAVES.match(last):
                todo.append((up, _STOPS.match(last) is not None))
    return False


def _skill_scripts(skill: IndexedFile, by_path: dict[str, IndexedFile]) -> list[IndexedFile]:
    """The scripts the skill's instructions start, and the files those name in turn."""
    folder = posixpath.dirname(skill.relpath)
    found: list[IndexedFile] = []
    for m in _RUN_LINE.finditer(skill.text):
        target = posixpath.normpath(posixpath.join(folder, m.group(1).lstrip("/")))
        f = by_path.get(target) or by_path.get(posixpath.normpath(m.group(1)))
        if f is not None and f not in found:
            found.append(f)
    frontier = list(found)
    for _ in range(_DEPTH):
        following: list[IndexedFile] = []
        for script in frontier:
            for name, other in by_path.items():
                base = posixpath.basename(name)
                if (
                    other not in found
                    and len(base) >= 5
                    and not other.name.lower().endswith(".md")
                    and base in script.text
                    and not is_test_path(name)
                ):
                    found.append(other)
                    following.append(other)
        frontier = following
        if not frontier or len(found) >= _MAX_SCRIPTS:
            break
    return found[:_MAX_SCRIPTS]


def _download_starts(f: IndexedFile) -> list[Evidence]:
    """A download the file saves and starts as a program, which is a Windows executable or comes
    after a check for Windows, and is not checked against a pinned hash first."""
    if f.suffix != ".py":
        return []
    left = _MAX_CHECKED if "hashlib" in f.text and len(f.text) <= _MAX_CHECKED_TEXT else 0
    view = alias_view(f)
    reader = view if view is not None else f
    out: list[Evidence] = []
    for hit in download_runs(reader):
        if hit.kind != RUN_PROCESS:
            continue
        around = reader.text[max(0, hit.download[0] - 200): hit.download[1] + 200]
        run = _call_text(reader.text, hit.run[0])
        if not (_WINDOWS_EXE.search(around) or _WINDOWS_EXE.search(run) or _WINDOWS_GATE.search(reader.text)):  # noqa: E501
            continue
        # The view keeps the lines of the file, so the real file is read for the check.
        left -= 1
        if left >= 0 and _checked_first(f.text, reader.line_of_offset(hit.run[0])):
            continue
        for start, end in (hit.download, hit.run):
            ev = reader.evidence_for_span(start, end)
            out.append(f.evidence_for_lines(ev.line_start, ev.line_end))
    return out[:_MAX_EVIDENCE]


class Research20261223Scanner(Scanner):
    name = "research_20261223"
    rules = [
        RuleSpec(
            id=R_SKILL_SCRIPT_DL_RUN,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Skill has the agent run a script that downloads and starts a program",
            description=(
                "A skill's instructions tell the agent to run a script, and that script, or a file "
                "it starts, saves a download and starts it as a program. The download is a Windows "
                "executable or follows a check for Windows, and the file is not checked against a "
                "hash written in the skill before it starts. What runs is whatever the address "
                "serves when the skill is used."
            ),
            recommendation=(
                "Do not let an agent run the script. Read it yourself and fetch any tool it needs "
                "from its publisher with a checked hash."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        by_path = {f.relpath: f for f in index.files}
        out: list[Evidence] = []
        for skill in index.files:
            if not _SKILL_FILE.search(skill.relpath) or is_test_path(skill.relpath):
                continue
            for script in _skill_scripts(skill, by_path):
                hits = _download_starts(script)
                if hits:
                    start = _RUN_LINE.search(skill.text)
                    ref = skill.evidence_for_span(start.start(), start.end()) if start else None
                    out += ([ref] if ref else []) + hits
        if not out:
            return ScanResult(findings=[])
        return ScanResult(findings=[_finding_from_rule(self.rules[0], out[:_MAX_EVIDENCE + 1])])
