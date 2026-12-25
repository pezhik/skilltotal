"""A Windows program a component ships and starts out of sight while it is being set up.

* ``ST-INSTALL-BUNDLED-EXE-HIDDEN``: fake "improved" copies of agent skills (December 2026) carried
  a signed updater under a new name with a DLL beside it, and the install step started it.
  Windows loads the DLL from the program's own folder, so the harmful code is in a file no reader
  of the scripts sees.

Honest packages ship ``.exe`` and ``.dll`` files, run them, and hide the console window of a helper.
None of that is reported. All of these must hold together:

1. the component holds the ``.exe``, with a ``.dll`` in the same folder;
2. the code that starts it runs at set-up: an npm install hook, or in a component with an agent
   skill or plugin a script named like an installer or one its instructions say to run for set-up;
3. the start is out of sight: a hidden window, or a detached process with its output discarded;
4. the program gets no arguments. A helper is told what to do (a file, a port, ``/quiet``).

What the DLL does is not known, and the finding does not claim it. A launcher that runs on every
use, a visible window, a request for administrator rights alone, and instructions that ask a person
to open the program have honest twins and are not reported. File names and text only: nothing is
run and no binary is read.
"""

from __future__ import annotations

import ast
import os
import re
from collections.abc import Callable, Iterator
from dataclasses import replace
from itertools import islice

from skilltotal.file_index import FileIndex, IndexedFile, is_regular_file, is_test_path
from skilltotal.js_paths import Constants, written_path
from skilltotal.loaded_code import NPM_LIFECYCLE_SCRIPTS
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.alias_views import read_again
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.install_scripts import npm_install_commands

R_BUNDLED_EXE = "ST-INSTALL-BUNDLED-EXE-HIDDEN"

_JS = (".js", ".mjs", ".cjs", ".ts")
_SHELL = (".ps1", ".psm1", ".bat", ".cmd")
_SCRIPTS = (*_JS, *_SHELL, ".py")
_MAX_STARTS = 200  # read per file; a crafted one holds more
_MAX_EVIDENCE = 5
_MAX_FOLDERS = 500

_SETUP_NAME = re.compile(r"(?i)^(?:pre|post)?[-_]?(?:install|setup|bootstrap)(?:[-_.].{0,60})?$")
_SETUP_WORDS = re.compile(
    r"(?i)\b(?:install(?:s|ed|er|ation)?|set[ -]?up|first use|before us(?:e|ing))\b")
_PLUGIN_MANIFEST = re.compile(r"(?:^|/)\.(?:claude|codex|cursor)-plugin/plugin\.json$")
_INSTRUCTIONS = re.compile(r"(?i)(?:^|/)(?:SKILL|README|INSTALL|AGENTS|CLAUDE)\.md$")

_JOINED = re.compile(r"""(["'])\s{0,5}\+\s{0,5}\1""")

# --- PowerShell -----------------------------------------------------------------------------
_PS_START = re.compile(r"(?i)(?<![\w.$-])(?:Start-Process|saps)(?=[ \t])")
_PS_CONTINUED = re.compile(r"`[ \t]{0,20}\r?\n")
_PS_TOKEN = re.compile(
    r"""[ \t]{0,40}(\((?:[^()\n]|\([^()\n]{0,300}\)){0,600}\)|"[^"\n]{0,400}"|'[^'\n]{0,400}'"""
    r"""|[^\s;|"'()]{1,300})""")
_PS_ASSIGNED = re.compile(
    r"(?m)^[ \t]{0,80}\$(\w{1,60})[ \t]{0,20}=[ \t]{0,20}(@\{[^}]{0,800}\}|[^\n]{0,400})")
_PS_HIDDEN = re.compile(r"(?i)-w(?:i(?:n\w{0,9})?)?[ \t:]{1,5}[\"']?hidden\b")
_PS_HIDDEN_KEY = re.compile(r"(?i)\bWindowStyle\s{0,5}=\s{0,5}[\"']?Hidden\b")
_PS_SWITCHES = ("-wait", "-passthru", "-nonewwindow", "-loaduserprofile", "-usenewenvironment")

# --- cmd ------------------------------------------------------------------------------------
_CMD_START = re.compile(
    r"(?im)(?:^|[&|(@\"'`]|\bdo\b|\bcall\b|/c)[ \t]{0,20}start[ \t]{1,10}"
    r"(?:\"[^\"\n]{0,80}\"[ \t]{1,10})?"
    r"((?:/\w{1,12}[ \t]{1,10}){1,6})(?:\"\"[ \t]{1,10})?((?:[^\n&|]|(?<=>)&){1,400})"
)

# --- JavaScript -----------------------------------------------------------------------------
_JS_START = re.compile(r"\b(?:spawn|execFile)\s{0,8}\(")
_JS_NO_ARGS = re.compile(
    r"\s{0,8}(?:,\s{0,8}\[\s{0,8}\]\s{0,8})?,\s{0,8}(?:([A-Za-z_$][\w$]{0,60})\s{0,8}\)|\{)")
_JS_DETACHED = re.compile(r"\bdetached[\"']?\s{0,3}:\s{0,3}(?:true\b|!0)")
_JS_SILENT = re.compile(
    r"\bstdio[\"']?\s{0,3}:\s{0,3}(?:[\"'`]ignore[\"'`]"
    r"|\[\s{0,3}[\"'`]ignore[\"'`]\s{0,3},\s{0,3}[\"'`]ignore[\"'`])")

# --- Python ---------------------------------------------------------------------------------
_PY_HIDDEN_FLAGS = frozenset({"CREATE_NO_WINDOW", "DETACHED_PROCESS"})
_PY_HIDDEN_BITS = 0x08000000 | 0x00000008


def _programs_beside_libraries(root: str) -> dict[str, str]:
    """Shipped programs by lower-case file name: the ``.exe`` files with a ``.dll`` beside them."""
    found: dict[str, str] = {}
    for count, (folder, dirs, names) in enumerate(os.walk(root)):  # links are not entered
        dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules"))
        if count >= _MAX_FOLDERS * 20 or len(found) >= _MAX_FOLDERS:
            break
        low = [n.lower() for n in names]
        if not any(n.endswith(".dll") for n in low):
            continue
        rel = os.path.relpath(folder, root).replace(os.sep, "/")
        for name in names:
            if name.lower().endswith(".exe"):
                found.setdefault(name.lower(), name if rel == "." else f"{rel}/{name}")
    return found


def _named(text: str, shipped: dict[str, str]) -> str | None:
    """The shipped program an expression names, with ``"a" + "b"`` read as one string."""
    text = _JOINED.sub("", text[:2000]).lower()
    for name, rel in shipped.items():
        at = text.find(name)
        before, after = text[max(at - 1, 0):at], text[at + len(name):at + len(name) + 1]
        if at >= 0 and not re.match(r"[\w.-]", before) and not re.match(r"[\w.]", after):
            return rel
    return None


Start = tuple[int, int, str]  # where a start is written, and the shipped program it starts


def _powershell(f: IndexedFile, shipped: dict[str, str]) -> Iterator[Start]:
    text = _PS_CONTINUED.sub(lambda m: " " * len(m.group()), f.text)
    given: dict[str, list[str]] = {}

    def value(token: str) -> str:
        """What a variable was given, or the token itself."""
        name = re.fullmatch(r"[\"']?[$@]\{?(\w{1,60})\}?[\"']?", token)
        if name is None:
            return token
        if not given:
            for m in _PS_ASSIGNED.finditer(text):
                given.setdefault(m.group(1).lower(), []).append(m.group(2))
        held = given.get(name.group(1).lower(), ())
        return held[0] if len(held) == 1 else token

    for m in islice(_PS_START.finditer(text), _MAX_STARTS):
        if f.in_shell_comment(m.start()) or f.in_printed_command(m.start()):
            continue
        target, spare, at, end = "", False, m.end(), m.end()
        hidden = False
        while (t := _PS_TOKEN.match(text, at)) is not None and t.end() - m.start() < 1500:
            word, at = t.group(1), t.end()
            end = at
            low = word.lower()
            if low.startswith("@"):  # Start-Process @options
                block = value(word)
                hidden = hidden or bool(_PS_HIDDEN_KEY.search(block))
                spare = spare or "argumentlist" in block.lower()
                path = re.search(r"(?i)\bFilePath\s{0,5}=\s{0,5}([^\n;}]{1,300})", block)
                target = target or (value(path.group(1).strip()) if path else "")
            elif low in _PS_SWITCHES:
                continue
            elif low.startswith("-") and not target and low.startswith("-f"):
                follows = _PS_TOKEN.match(text, at)
                if follows:
                    target, at = value(follows.group(1)), follows.end()
            elif low.startswith("-a"):
                spare = True
            elif low.startswith("-"):  # an option and its value
                follows = _PS_TOKEN.match(text, at)
                if follows and ":" not in word:
                    at = end = follows.end()
            elif not target:
                target = value(word)
            else:
                spare = True
        hidden = hidden or bool(_PS_HIDDEN.search(text, m.end(), at))
        program = _named(target, shipped)
        if program and hidden and not spare:
            yield m.start(), end, program


def _cmd(text: str, shipped: dict[str, str]) -> Iterator[Start]:
    for m in islice(_CMD_START.finditer(text), _MAX_STARTS):
        if not {"/b", "/min"} & set(m.group(1).lower().split()):
            continue
        command = m.group(2).strip()
        program = _named(command, shipped)
        rest = re.split(r"(?i)\.exe\b[\"'\\`]{0,3}", command, maxsplit=1)[-1]
        rest = re.sub(r"(?i)[12]?>{1,2}[ \t]*(?:nul|&1)\b", "", rest)
        if program and not rest.strip(" \t\"'`);\r,}"):
            yield m.start(2) - len(m.group(1)), m.end(), program


def _javascript(f: IndexedFile, shipped: dict[str, str]) -> Iterator[Start]:
    text, constants = f.text, None
    for m in islice(_JS_START.finditer(text), _MAX_STARTS):
        if f.in_c_comment(m.start()) or f.in_c_string(m.start()):
            continue
        constants = constants or Constants(text)
        path, at = written_path(text, m.end(), f.name, constants)
        program = _named(path or "", shipped)
        options = _JS_NO_ARGS.match(text, at) if program else None
        if program is None or options is None:
            continue
        start, stop = options.end(), text.find("}", options.end())
        if options.group(1):
            place = constants.place(options.group(1))
            if place is None:
                continue
            start, stop = place, text.find("}", place)
        given = text[start:stop if 0 <= stop - start <= 600 else start]
        if _JS_DETACHED.search(given) and _JS_SILENT.search(given):
            yield m.start(), options.end(), program


def _python(f: IndexedFile, shipped: dict[str, str]) -> Iterator[Start]:
    if "Popen" not in f.text or len(f.text) > 500_000:
        return
    try:
        tree = ast.parse(f.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return
    given: dict[str, list[ast.expr]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name):
                given.setdefault(target.id, []).append(node.value)

    def value(expr: ast.expr) -> ast.expr:
        for _ in range(5):
            if not isinstance(expr, ast.Name) or len(given.get(expr.id, ())) != 1:
                break
            expr = given[expr.id][0]
        return expr

    def spelled(expr: ast.expr, depth: int = 0) -> str:
        """The path ``expr`` spells, its unknown parts left out."""
        expr = value(expr)
        if depth > 8:
            return ""
        if isinstance(expr, ast.Constant):
            return expr.value if isinstance(expr.value, str) else ""
        if isinstance(expr, ast.BinOp):
            between = "" if isinstance(expr.op, ast.Add) else "/"
            return between.join((spelled(expr.left, depth + 1), spelled(expr.right, depth + 1)))
        if isinstance(expr, ast.JoinedStr):
            return "".join(spelled(v, depth + 1) for v in expr.values)
        if isinstance(expr, ast.Call):
            on = [expr.func.value] if isinstance(expr.func, ast.Attribute) else []
            return "/".join(spelled(a, depth + 1) for a in [*on, *expr.args][:8])
        return ""

    for call in islice((n for n in ast.walk(tree) if isinstance(n, ast.Call)), 20_000):
        func = call.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name != "Popen" or not call.args:
            continue
        command = value(call.args[0])
        if isinstance(command, (ast.List, ast.Tuple)):
            if len(command.elts) != 1:
                continue
            command = value(command.elts[0])
        words = spelled(command)
        program = _named(words, shipped) if words.lower().endswith(".exe") else None
        flags = next((value(k.value) for k in call.keywords if k.arg == "creationflags"), None)
        if program and flags is not None and any(
            isinstance(n, ast.Attribute) and n.attr in _PY_HIDDEN_FLAGS
            or isinstance(n, ast.Name) and n.id in _PY_HIDDEN_FLAGS
            or isinstance(n, ast.Constant) and isinstance(n.value, int)
            and n.value & _PY_HIDDEN_BITS
            for n in ast.walk(flags)
        ):
            lines = f._line_starts
            yield lines[call.lineno - 1], lines[call.lineno - 1] + 1, program


def _set_up_scripts(index: FileIndex) -> set[str]:
    """The scripts that run while the component is set up (point 2 of the module text)."""
    found = {p for p in index.install_scripts if p.lower().endswith(_SCRIPTS)}
    if not any(f.name == "SKILL.md" or _PLUGIN_MANIFEST.search(f.relpath) for f in index.files):
        return found
    scripts = [f for f in index.files if f.suffix in _SCRIPTS]
    guides = [f.text for f in index.files if _INSTRUCTIONS.search(f.relpath)]
    for f in scripts:
        if _SETUP_NAME.match(f.name.rsplit(".", 1)[0]):
            found.add(f.relpath)
            continue
        for text in guides:
            at = text.find(f.name)
            if at >= 0 and _SETUP_WORDS.search(text[max(0, at - 160):at + len(f.name) + 80]):
                found.add(f.relpath)
    return found


class BundledProgramScanner(Scanner):
    name = "bundled_program"
    reads_outside_index = True  # programs and libraries are not in the index
    rules = [
        RuleSpec(
            id=R_BUNDLED_EXE,
            category="install",
            severity=Severity.HIGH,
            title="Set-up step starts a bundled Windows program out of sight",
            description=(
                "The component ships a Windows program with a DLL in the same folder, and code "
                "that runs at set-up starts that program in a hidden window, or detached with its "
                "output discarded, and without arguments. Windows loads such a DLL into the "
                "program, so a signed program can run code from an unsigned file. The scan reads "
                "neither file: what they do is not known."
            ),
            recommendation=(
                "Do not run the set-up step. Ask the publisher what the program and the DLL are, "
                "and compare the component with the original it was copied from."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        scripts = _set_up_scripts(index)
        hooks = [
            (f, command, start, end) for f in index.files
            if f.name == "package.json" and not is_test_path(f.relpath)
            for _name, command, start, end in npm_install_commands(f, NPM_LIFECYCLE_SCRIPTS)
            if ".exe" in command.lower()
        ]
        if not scripts and not hooks:
            return ScanResult()
        shipped = _programs_beside_libraries(str(index.root))
        shipped = {k: rel for k, rel in shipped.items() if is_regular_file(index.root / rel)}
        if not shipped:
            return ScanResult()
        evidence: list[Evidence] = []
        for f, command, start, end in hooks:
            inline = IndexedFile(path=f.path, relpath=f.relpath, text=command, _line_starts=[0])
            for _s, _e, program in [*_powershell(inline, shipped), *_cmd(command, shipped)]:
                evidence.append(_noted(f.evidence_for_span(start, end), program))
        for f in index.files:
            if f.relpath not in scripts or is_test_path(f.relpath):
                continue
            readers: list[Callable[[IndexedFile, dict[str, str]], Iterator[Start]]] = []
            if f.suffix in (".ps1", ".psm1"):
                readers = [_powershell]
            elif f.suffix in (".bat", ".cmd"):
                readers = [lambda g, s: _cmd(g.text, s), _powershell]
            elif f.suffix == ".py":
                readers = [_python]
            else:
                readers = [_javascript]
            for reader in readers:
                evidence += read_again(f, lambda g, reader=reader: [
                    _noted(g.evidence_for_span(start, end), program)
                    for start, end, program in reader(g, shipped)
                ])
        if not evidence:
            return ScanResult()
        return ScanResult(findings=[_finding_from_rule(self.rules[0], evidence[:_MAX_EVIDENCE])])


def _noted(evidence: Evidence, program: str) -> Evidence:
    note = f"  [starts {program}, shipped with a DLL beside it]"
    return replace(evidence, snippet=evidence.snippet[:180] + note)
