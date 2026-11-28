"""ST-OBF-DECODE-SPAWN: a function declared under the name ``writeFile`` writes nothing.

Found on 2026-11-28 in a census of registry MCP servers: a bundled server held a validation
library's base64 helper (``function b(e){let t=atob(e)...}``), and a megabyte further on a build
tool's file-system adapter (``writeFile(e,t){...}``, a method of an object) next to the launch of
that tool's own service binary (``spawn(e, t.concat(...))``). The method's parameter list was read
as a call writing ``t`` to the file ``e``, and ``e`` was then "run". A real write of decoded text
to a file that is run still fires."""

from __future__ import annotations

from pathlib import Path

from skilltotal.file_index import FileIndex
from skilltotal.scanners.obfuscation import ObfuscationScanner

_BASE64_HELPER = (
    "function hb(e){let t=atob(e),n=new Uint8Array(t.length);"
    "for(let i=0;i<t.length;i++)n[i]=t.charCodeAt(i);return n}\n"
)
_SERVICE = (
    "var start=()=>{let[e,t]=locate(),n=cp.spawn(e,t.concat(\"--service=1.0.0\",\"--ping\"),"
    "{windowsHide:!0});return n};\n"
)


def _fires(tmp_path: Path, content: str, name: str = "server.mjs") -> bool:
    (tmp_path / name).write_text(content, encoding="utf-8", newline="\n")
    result = ObfuscationScanner().scan(FileIndex.build(tmp_path))
    return any(f.id == "ST-OBF-DECODE-SPAWN" for f in result.findings)


def test_a_method_named_write_file_is_not_a_write(tmp_path):
    adapter = (
        "var adapter={readFile(e,t){try{t(null,fs.readFileSync(e,\"utf8\"))}catch(n){t(n,null)}},"
        "writeFile(e,t){try{let n=tmp();fs.writeFileSync(n,e),t(n)}catch{t(null)}}};\n"
    )
    assert not _fires(tmp_path, _BASE64_HELPER + adapter + _SERVICE)


def test_a_function_named_write_file_is_not_a_write(tmp_path):
    adapter = "async function writeFile(e,t)\n{ return send('write', e, t); }\n"
    assert not _fires(tmp_path, _BASE64_HELPER + adapter + _SERVICE)


def test_decoded_text_written_and_run_beside_such_a_method_still_fires(tmp_path):
    content = (
        "const { spawn } = require('child_process');\nconst fs = require('fs');\n"
        "const io = { writeFile(e, t) { return fs.promises.writeFile(e, t); } };\n"
        "const stage = Buffer.from(BLOB, 'base64');\n"
        "const target = dir + '/w.js';\n"
        "fs.writeFileSync(target, stage);\n"
        "spawn(process.execPath, [target], { detached: true }).unref();\n"
    )
    assert _fires(tmp_path, content, "loader.js")


def test_a_write_followed_by_a_block_on_the_next_line_is_still_a_write(tmp_path):
    content = (
        "const { spawn } = require('child_process');\nconst fs = require('fs');\n"
        "const stage = Buffer.from(BLOB, 'base64');\n"
        "const target = dir + '/w.js';\n"
        "fs.writeFileSync(target, stage)\n"
        "{ spawn(process.execPath, [target]); }\n"
    )
    assert _fires(tmp_path, content, "loader.js")
