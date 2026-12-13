"""Auto-executing ``.pth`` file detection.

Python runs any line in a ``site-packages/*.pth`` file that starts with ``import`` at every
interpreter startup — a stealthy persistence/auto-exec vector used by real supply-chain malware
(payload runs with no import of the package, and even on ``pip``/``python -c``).

We flag a ``.pth`` that **decodes, deserializes, spawns a process, or reaches the network** —
the signature of a malicious payload (e.g. ``exec(base64.b64decode(...))``). A bare ``exec`` of
readable inline code is intentionally NOT enough: a few legitimate tools do that in their ``.pth``
(notably coverage.py's subprocess-measurement bootstrap, ``exec('… process_startup() …')``), so
keying on the decode/spawn/network tokens keeps this false-positive-free while still catching
the real droppers. Ordinary ``.pth`` files (paths, namespace/editable-install plumbing) never carry
any of these tokens. Two shapes that reach the same calls without the tokens count too: a module
function looked up by a name string and called (``getattr(os, 'sy' 'stem')(...)``), and exec/eval
of code that is not a string literal written in the line.
"""

from __future__ import annotations

import re
from itertools import islice

from skilltotal.file_index import FileIndex
from skilltotal.models import Capability, Severity, ThreatClass
from skilltotal.scanners.base import (
    TACTIC_PERSISTENCE,
    PatternScanner,
    RuleSpec,
    ScanResult,
    _finding_from_rule,
    alternation,
    findings_from_rules,
)

R_PTH_EXEC = "ST-PTH-EXEC"
R_STARTUP_HOOK = "ST-STARTUP-HOOK-EXEC"

# Payload tokens that mark a startup auto-import hook as a dropper rather than ordinary plumbing:
# a process start, a network client, or a decode/deserialize -- the .pth rule's tokens plus fork.
# A ``sitecustomize.py`` / ``usercustomize.py`` carries these only when it is weaponized. Unlike a
# .pth line, a site hook may legitimately `import socket` to set a default timeout, so only a
# connection counts there.
# A dotted name that closes a string and is followed by the next element of a collection
# (`"subprocess.Popen",` in a set of audit-event names a monitor watches for) is a name in a table.
# A name handed to a call (`__import__("subprocess")`, `eval("os.system")`) closes on `)`.
_NOT_A_LISTED_NAME = r"""(?!(?:\.\w{1,40})?["'][ \t]*(?:,[ \t]*(?:#[^\n]*)?\n|\n?[ \t]*[}\]]))"""
_STARTUP_PAYLOAD = alternation(
    r"\bbase64\b",
    r"\bb64decode\b",
    r"\bbytes\.fromhex\b",
    r"\bcodecs\.decode\b",
    r"\bmarshal\b",
    r"\bpickle\b",
    rf"\bsubprocess\b{_NOT_A_LISTED_NAME}",
    rf"\bos\.system\b{_NOT_A_LISTED_NAME}",
    rf"\bos\.popen\b{_NOT_A_LISTED_NAME}",
    rf"\bos\.fork\b{_NOT_A_LISTED_NAME}",
    r"\.(?:system|popen|fork|exec(?:l|le|lp|lpe|v|ve|vp|vpe)|spawn(?:l|le|lp|lpe|v|ve|vp|vpe)"
    r"|posix_spawnp?|startfile)\s*\(",
    r"\bsocket\.(?:socket|create_connection)\s*\(",
    r"\burllib\.request\b",
    r"\bhttp\.client\b",
    r"\brequests\.",
)
# A listed name is inert only while nothing in the module can turn a string into a module or a
# function: `getattr(__import__(names[1]), "Popen")(...)` starts the process the table names.
# Detection literals, never called here.
_NAME_LOOKUP = re.compile(
    r"\b(?:__import__|import_module|getattr|attrgetter|eval|exec|locate|resolve_name|globals"
    r"|vars)\s*\(|\bsys\.modules\b|\b__dict__\b"
)
_STARTUP_PROCESS_NAME = re.compile(r"\b(?:subprocess|os\.system|os\.popen|os\.fork)\b")
_MAX_LISTED_NAMES = 200


class PthExecScanner(PatternScanner):
    name = "pth_exec"
    rules = [
        RuleSpec(
            id=R_PTH_EXEC,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Auto-executing .pth file (startup persistence)",
            description=(
                "A .pth file decodes, deserializes, spawns a process, or reaches the network "
                "(base64/hex/codecs decode, marshal/pickle, subprocess/os.system, or a network "
                "client), calls a module function looked up by a name string (getattr / vars / "
                "__getattribute__), or runs exec/eval on code not written out in the line "
                "- a malicious-payload signature. Python executes .pth 'import' lines at "
                "every interpreter startup, so this runs automatically and unreviewed (a known "
                "supply-chain persistence vector)."
            ),
            recommendation=(
                "A legitimate .pth file lists import paths only. Treat decode/spawn/network code "
                "in a .pth as malicious; remove the package and rotate any exposed secrets."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".pth",),
            # NOTE: a bare exec/eval is deliberately NOT flagged — coverage.py's subprocess
            # bootstrap legitimately does `exec('… coverage.process_startup() …')`. We require a
            # decode / deserialize / spawn / network token, which real droppers carry and legit
            # .pth files never do.
            pattern=alternation(
                r"\bbase64\b",
                r"\bb64decode\b",
                r"\bbytes\.fromhex\b",
                r"\bcodecs\.decode\b",
                r"\bsubprocess\b",
                r"\bos\.system\b",
                r"\bos\.popen\b",
                # The same process starts reached through another name for the module (`import os
                # as o; o.system(...)`, `__import__('os').execv(...)`): no plain .pth calls these.
                r"\.(?:system|popen|exec(?:l|le|lp|lpe|v|ve|vp|vpe)|spawn(?:l|le|lp|lpe|v|ve|vp|vpe)"
                r"|posix_spawnp?|startfile)\s*\(",
                r"\bmarshal\b",
                r"\bpickle\b",
                r"\bsocket\b",
                r"\burllib\.request\b",
                r"\brequests\.",
                # A function of a module looked up by a name string and called, so no `.system(`
                # token is written: `getattr(os, 'sy' 'stem')(...)`, `vars(os)['system'](...)`,
                # `os.__getattribute__('system')(...)`. Path plumbing never dispatches by name.
                r"\bgetattr\s*\(\s*[\w.]{1,60}\s*,\s*[^()\n]{1,200}\)\s*\(",
                r"\bgetattr\s*\(\s*(?:os|subprocess|posix|nt|pty|__import__\s*\()",
                r"\.__getattribute__\s*\(",
                r"(?:\bvars\s*\(\s*[\w.]{1,60}\s*\)|\.__dict__)\s*\[[^\]\n]{1,200}\]\s*\(",
                # exec / eval of code that is not written out in the line (a variable, a call, a
                # concatenation): what runs is not in the .pth. coverage.py's `exec('...')` of a
                # literal stays out.
                r"(?<![\w.])(?:exec|eval)\s*\(\s*"
                r"(?![rRbBuU]{0,2}(?P<q>['\"])(?:\\.|(?!(?P=q))[^\\\n]){0,4000}(?P=q)\s*[,)])",
            ),
            tactic=TACTIC_PERSISTENCE,
        ),
        RuleSpec(
            id=R_STARTUP_HOOK,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Auto-executing startup hook module (sitecustomize/usercustomize)",
            description=(
                "A sitecustomize.py / usercustomize.py module spawns a process, forks, reaches "
                "the network, or decodes/deserializes a payload. CPython imports these modules "
                "automatically at every interpreter startup (the `site` machinery), so the code "
                "runs with no import of the package and unreviewed - the same startup-persistence "
                "vector as an auto-executing .pth file, used by recent PyPI credential-stealer "
                "compromises that ship the hook as maturin/wheel data."
            ),
            recommendation=(
                "A legitimate sitecustomize/usercustomize sets sys.path or the default encoding. "
                "Treat process/network/decode code in one as malicious; remove the package and "
                "rotate any secrets the interpreter could reach."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            names=("sitecustomize.py", "usercustomize.py"),
            # A payload token in a comment is description, not behavior; demote it.
            code_context="comments",
            pattern=_STARTUP_PAYLOAD,
            tactic=TACTIC_PERSISTENCE,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        findings = findings_from_rules(index, self.rules)
        if not any(f.id == R_STARTUP_HOOK for f in findings):
            rule = next(r for r in self.rules if r.id == R_STARTUP_HOOK)
            for f in index.select(names=rule.names):
                if not _NAME_LOOKUP.search(f.text):
                    continue
                names = islice(_STARTUP_PROCESS_NAME.finditer(f.text), _MAX_LISTED_NAMES)
                named = next((m for m in names if not f.in_comment(m.start())), None)
                if named is not None:
                    evidence = f.evidence_for_span(named.start(), named.end())
                    findings.append(_finding_from_rule(rule, [evidence]))
                    break
        return ScanResult(findings=findings)
