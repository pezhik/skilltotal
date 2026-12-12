"""A timer runs only its first argument as code (ST-OBF-DECODE-EXEC, decoded-variable flow).

`setTimeout(code, delay, ...args)` evaluates `code` when it is a string; the delay and the
callback's arguments are never executed. A bundle that hex-decodes a name for a UUID helper and,
a few statements later, declares a class method `setTimeout(e, t, r) { ... }` whose last parameter
has the same one-letter name is not a decode-and-execute.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from skilltotal.engine import analyze_directory
from skilltotal.models import Component


def _ids(root: Path) -> set[str]:
    report = analyze_directory(root, Component(name="x", type="directory", source=str(root)))
    return {f.id for f in report.findings}


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (root / rel).write_text(text, encoding="utf-8")
    return root


# Shape of a bundled UUIDv5 helper followed by a clock class with a `setTimeout` method.
_BUNDLE_HONEST = (
    "function uuid5(e,t){let r=Buffer.from(t.replace(/-/g,\"\"),\"hex\"),"
    "o=hash(r);return o}\n"
    "class Clock{now(){return Date.now()}setTimeout(e,t,r){let o=setTimeout(e,t);"
    "if(r?.unref)o.unref();return o}}\n"
)


@pytest.mark.parametrize(
    "source",
    [
        _BUNDLE_HONEST,
        # The decoded bytes passed as the callback's argument: data, not code.
        "const key = Buffer.from(hexKey, 'hex');\nsetTimeout(useKey, 10, key);\n",
        "const raw = atob(blob);\nsetInterval(tick, 1000, raw);\n",
    ],
)
def test_a_decoded_name_in_a_later_timer_argument_is_not_decode_exec(tmp_path, source):
    assert "ST-OBF-DECODE-EXEC" not in _ids(_write(tmp_path, {"bundle.js": source}))


@pytest.mark.parametrize(
    "source",
    [
        "const code = atob(payload);\nsetTimeout(code, 0);\n",
        "const code = atob(payload);\nsetTimeout(code, delay);\n",
        "const code = atob(payload);\nsetInterval(code);\n",
        "const code = Buffer.from(h, 'hex').toString();\nsetTimeout(code.toString(), 5);\n",
        # The Function constructor still runs its last argument.
        "const body = atob(payload);\nnew Function('a', 'b', body)(1, 2);\n",
    ],
)
def test_a_decoded_name_a_sink_runs_is_still_decode_exec(tmp_path, source):
    assert "ST-OBF-DECODE-EXEC" in _ids(_write(tmp_path, {"stage.js": source}))
