"""ST-OBF-DECRYPT-EXEC: a sandbox that runs a script read from disk is not run by a decryption
that happens to sit near it.

Found on 2026-11-28 in a census of registry MCP servers: a test tool loaded the project's own
browser script into ``vm.runInNewContext(source, sandbox)`` (``source`` read from disk as text)
and, in a test case a few lines below, decrypted an AES-GCM envelope to compare it with the
script's output. The two were paired because they sit close together. What the sandbox runs is a
file in the clear; decrypted bytes that do get to a sink, or a sink next to a decryption in a
file that also writes files, still fire."""

from __future__ import annotations

from pathlib import Path

from skilltotal.file_index import FileIndex
from skilltotal.scanners.obfuscation import ObfuscationScanner

_HEAD = (
    "const fs = require('node:fs');\n"
    "const vm = require('node:vm');\n"
    "const { webcrypto } = require('node:crypto');\n"
    "const source = fs.readFileSync(__dirname + '/../web/app.js', 'utf8');\n"
)
_DECRYPT = (
    "async function check(envelope, key) {\n"
    "  const raw = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: envelope.nonce },\n"
    "    key, envelope.ciphertext);\n"
    "  return new TextDecoder().decode(raw);\n"
    "}\n"
)


def _fires(tmp_path: Path, content: str, name: str = "check.cjs") -> bool:
    (tmp_path / name).write_text(content, encoding="utf-8", newline="\n")
    result = ObfuscationScanner().scan(FileIndex.build(tmp_path))
    return any(f.id == "ST-OBF-DECRYPT-EXEC" for f in result.findings)


def test_a_script_read_from_disk_and_run_in_a_sandbox_is_not_decrypted_code(tmp_path):
    content = _HEAD + "vm.runInNewContext(source, { window: {}, crypto: webcrypto });\n" + _DECRYPT
    assert not _fires(tmp_path, content)


def test_the_same_with_a_script_object(tmp_path):
    content = _HEAD + "new vm.Script(source).runInNewContext({});\n" + _DECRYPT
    assert not _fires(tmp_path, content)


def test_decrypted_text_run_in_the_sandbox_still_fires(tmp_path):
    content = _HEAD + _DECRYPT + (
        "async function main(envelope, key) {\n"
        "  const stage = await check(envelope, key);\n"
        "  vm.runInNewContext(stage, {});\n"
        "}\n"
    )
    assert _fires(tmp_path, content)


def test_a_decrypted_value_handed_into_the_sandbox_still_fires(tmp_path):
    content = _HEAD + _DECRYPT + (
        "async function main(envelope, key) {\n"
        "  const stage = await check(envelope, key);\n"
        "  vm.runInNewContext(source, { stage });\n"
        "}\n"
    )
    assert _fires(tmp_path, content)


def test_a_file_that_writes_the_decrypted_bytes_and_reads_them_back_still_fires(tmp_path):
    content = (
        "const fs = require('node:fs');\n"
        "const crypto = require('node:crypto');\n"
        "const d = crypto.createDecipheriv('aes-256-cbc', key, iv);\n"
        "fs.writeFileSync('stage.js', Buffer.concat([d.update(blob), d.final()]));\n"
        "const source = fs.readFileSync('stage.js', 'utf8');\n"
        "eval(source);\n"
    )
    assert _fires(tmp_path, content, "load.js")


def test_a_name_given_a_second_value_is_not_the_file_as_read(tmp_path):
    content = (
        "const fs = require('node:fs');\n"
        "const crypto = require('node:crypto');\n"
        "let source = fs.readFileSync('stage.bin', 'utf8');\n"
        "const d = crypto.createDecipheriv('aes-256-cbc', key, iv);\n"
        "d.on('data', (c) => { source = c; });\n"
        "d.on('end', () => eval(source));\n"
    )
    assert _fires(tmp_path, content, "load.js")


def test_new_function_with_the_code_as_a_later_argument_still_fires(tmp_path):
    content = (
        "const fs = require('node:fs');\n"
        "const crypto = require('node:crypto');\n"
        "const names = fs.readFileSync('names.txt', 'utf8');\n"
        "const d = crypto.createDecipheriv('aes-256-cbc', key, iv);\n"
        "let out = '';\n"
        "d.on('data', (c) => { out += c; });\n"
        "d.on('end', () => new Function(names, out)());\n"
    )
    assert _fires(tmp_path, content, "load.js")
