"""Precision fixes from a fresh holdout sample: benign shapes stay quiet, the attack still fires.

Each test pairs a look-alike that a code rule reported with attack shapes close to it that must
stay reported. All samples are synthetic.
"""

from __future__ import annotations

from pathlib import Path

from skilltotal.engine import analyze_directory
from skilltotal.models import Component


def _scan(root: Path, files: dict[str, str]):
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    return analyze_directory(root, Component(name="x", type="package", source="x"))


def _ids(root: Path, files: dict[str, str]) -> set[str]:
    return {f.id for f in _scan(root, files).findings}


def _fires(root: Path, files: dict[str, str], rule: str) -> None:
    hits = [f for f in _scan(root, files).findings if f.id == rule]
    assert hits and all(f.evidence for f in hits)


# --- ST-OBF-DECODE-EXEC: an apostrophe in a template literal's text opens no string ------------
DECODE_EXEC = "ST-OBF-DECODE-EXEC"
_SECRET_HELPER = (
    "import { readFile } from 'node:fs/promises';\n"
    "import { timingSafeEqual } from 'node:crypto';\n"
    "async function secretOf(id) {\n"
    "  const text = await readFile(`/tmp/${id}.token`, 'utf8').catch(() => '');\n"
    "  return /^[0-9a-f]{64}$/.test(text) ? Buffer.from(text, 'hex') : undefined;\n"
    "}\n"
)


def _exchange(timer: str) -> str:
    return _SECRET_HELPER + (
        "export function exchange(socket, key, fields, expected, timeoutMs, finish, reject) {\n"
        f"  const timer = {timer};\n"
        "  socket.once('close', () => {\n"
        "    const given = /^x-mac:[ \\t]*([0-9a-f]{64})$/im.exec(fields)?.[1];\n"
        "    const signed = key !== undefined && given !== undefined && timingSafeEqual(\n"
        "      Buffer.from(given, 'hex'),\n"
        "      Buffer.from(expected, 'hex'),\n"
        "    );\n"
        "    finish(() => signed);\n"
        "  });\n"
        "  return timer;\n"
        "}\n"
    )


def test_obf_timer_with_an_apostrophe_in_a_template_is_quiet(tmp_path):
    # The runner's shape: the timer's callback builds a message with "runner's"; a hex decode a
    # few lines below only feeds an HMAC comparison.
    timer = (
        "setTimeout(\n"
        "    () => finish(() => reject(\n"
        "      new Error(`the runner's answer took ${timeoutMs / 1000} s`))),\n"
        "    timeoutMs,\n"
        "  )"
    )
    assert DECODE_EXEC not in _ids(tmp_path / "flat", {"runner.ts": _exchange(timer)})
    # An apostrophe in a template nested in a `${...}` value.
    nested = (
        "setTimeout(\n"
        "    () => finish(() => reject(\n"
        "      new Error(`${`the runner's`} answer took ${timeoutMs} ms`))),\n"
        "    timeoutMs,\n"
        "  )"
    )
    assert DECODE_EXEC not in _ids(tmp_path / "nested", {"runner.ts": _exchange(nested)})


def test_obf_decoded_text_run_by_a_timer_or_eval_still_fires(tmp_path):
    unwrap = "function unwrap(s) { return Buffer.from(s, 'base64').toString(); }\n"
    blob = "const blob = process.argv[2];\n"
    sinks = {
        "timer": "setTimeout(unwrap(blob), 0);\n",
        "timer_after_apostrophe": (
            "setTimeout(`${'it' + \"'s\"}` && unwrap(blob), 0);\n"
        ),
        "eval_template_value": "eval(`${unwrap(blob)}`);\n",
        "eval_template_apostrophe": "eval(`it's ${unwrap(blob)}`);\n",
        "eval_after_template_apostrophe": "eval(`// it's\\n` + unwrap(blob));\n",
        "eval_after_nested_template": "eval(`${`it's`}` + unwrap(blob));\n",
    }
    for label, sink in sinks.items():
        _fires(tmp_path / label, {"loader.js": unwrap + blob + sink}, DECODE_EXEC)


def test_obf_decode_run_beside_a_backtick_that_opens_no_template_still_fires(tmp_path):
    # A backtick in a regex literal or a comment opens no template: the brackets after it count.
    unwrap = "function unwrap(s) { return Buffer.from(s, 'base64').toString(); }\n"
    unwrap_regex = (
        "function unwrap(s) {\n  const t = s.replace(/`/g, '');\n"
        "  return Buffer.from(t, 'base64').toString();\n}\n"
    )
    blob = "const blob = process.argv[2];\n"
    tails = {
        "timer_regex": "setTimeout(unwrap(blob).replace(/`/g, ''), 0);\n",
        "eval_regex": "eval(unwrap(blob).replace(/`/g, ''));\n",
        "timer_comment": "setTimeout(\n  // strip the trailing ` mark first\n  unwrap(blob), 0);\n",
        "eval_comment": "eval(\n  // the packer adds one ` at the end\n  unwrap(blob));\n",
        "stored_regex": "const code = unwrap(blob).replace(/`/g, '');\neval(code);\n",
        "stored_comment": "const code = unwrap(blob); // drop ` later\nsetTimeout(code, 0);\n",
        # Real templates around the decode still read as code in their values.
        "paren_in_text": "setTimeout(`it's done (ok} ${unwrap(blob)}`, 0);\n",
        "deep_nesting": "eval(`${`a ${`b'`}`}` + unwrap(blob));\n",
    }
    for label, tail in tails.items():
        _fires(tmp_path / label, {"loader.js": unwrap + blob + tail}, DECODE_EXEC)
    helper = unwrap_regex + blob + "setTimeout(unwrap(blob), 0);\n"
    _fires(tmp_path / "helper_regex", {"loader.js": helper}, DECODE_EXEC)

