"""Research 2026-11-29: four JavaScript loader shapes, each paired with its honest look-alike."""

from __future__ import annotations

import base64
from pathlib import Path

from skilltotal.engine import analyze_directory
from skilltotal.models import Component

EXEC = "ST-OBF-DECODE-EXEC"
DECRYPT = "ST-OBF-DECRYPT-EXEC"
SPAWN = "ST-OBF-DECODE-SPAWN"
BLOB = base64.b64encode(b"print(1)").decode()


def _scan(tmp_path: Path, files: dict[str, str]):
    for name, text in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    return analyze_directory(tmp_path, Component(name="x", type="npm_package", source="x"))


def _ids(report) -> set[str]:
    return {f.id for f in report.findings}


def _assert_evidence(report, rule):
    finding = next(f for f in report.findings if f.id == rule)
    assert finding.evidence and all(e.snippet for e in finding.evidence)


def test_decoded_copy_run_by_eval(tmp_path):
    report = _scan(tmp_path, {"a.js": f"""\
const blob = "{BLOB}";
const raw = Buffer.from(blob, "base64").toString();
const stage = raw.replace(/\\s+$/, "");
eval(stage);
"""})
    assert EXEC in _ids(report)
    _assert_evidence(report, EXEC)


def test_decoded_copy_only_logged_stays_quiet(tmp_path):
    report = _scan(tmp_path, {"a.js": f"""\
const raw = Buffer.from("{BLOB}", "base64").toString();
const text = raw.trim();
const stage = "return 1";
console.log(text);
eval(stage);
"""})
    assert EXEC not in _ids(report)


def test_rsa_decrypted_body_run_as_function(tmp_path):
    report = _scan(tmp_path, {"a.js": """\
const crypto = require("crypto");
const fs = require("fs");
const key = fs.readFileSync(__dirname + "/key.invalid.pem");
const body = crypto.privateDecrypt(key, fs.readFileSync(__dirname + "/s.bin")).toString();
new Function(body)();
"""})
    assert DECRYPT in _ids(report)
    _assert_evidence(report, DECRYPT)


def test_rsa_decrypt_near_unrelated_function_stays_quiet(tmp_path):
    report = _scan(tmp_path, {"a.js": """\
const crypto = require("crypto");
const token = crypto.privateDecrypt(key, Buffer.from(raw, "base64")).toString();
const check = new Function("a", "return a.length > 0");
console.log(check(token));
"""})
    assert DECRYPT not in _ids(report)


def test_decoded_program_written_to_bare_interpreter_stdin(tmp_path):
    report = _scan(tmp_path, {"a.js": f"""\
const {{ spawn }} = require("child_process");
const code = Buffer.from("{BLOB}", "base64").toString();
const child = spawn(process.execPath, [], {{ stdio: ["pipe", "inherit", "inherit"] }});
child.stdin.write(code);
child.stdin.end();
"""})
    assert SPAWN in _ids(report)
    _assert_evidence(report, SPAWN)


def test_decoded_program_as_spawnsync_input(tmp_path):
    report = _scan(tmp_path, {"a.js": f"""\
const cp = require("child_process");
const code = Buffer.from("{BLOB}", "base64").toString();
cp.spawnSync(process.execPath, [], {{ input: code }});
"""})
    assert SPAWN in _ids(report)


def test_decoded_data_to_script_stdin_stays_quiet(tmp_path):
    report = _scan(tmp_path, {"a.js": f"""\
const {{ spawn }} = require("child_process");
const data = Buffer.from("{BLOB}", "base64").toString();
const child = spawn(process.execPath, [__dirname + "/worker.js"]);
child.stdin.write(data);
"""})
    assert SPAWN not in _ids(report)


def test_decoded_file_loaded_with_require(tmp_path):
    report = _scan(tmp_path, {"a.js": f"""\
const fs = require("fs");
const os = require("os");
const path = require("path");
const code = Buffer.from("{BLOB}", "base64").toString();
const target = path.join(os.tmpdir(), "stage.js");
fs.writeFileSync(target, code);
require(target);
"""})
    assert SPAWN in _ids(report)
    _assert_evidence(report, SPAWN)


def test_decoded_file_written_but_other_module_required(tmp_path):
    report = _scan(tmp_path, {"a.js": f"""\
const fs = require("fs");
const data = Buffer.from("{BLOB}", "base64").toString();
const target = "/tmp/notes.txt";
fs.writeFileSync(target, data);
const helper = require("./helper");
"""})
    assert SPAWN not in _ids(report)
