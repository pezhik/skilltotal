"""ST-OBF-DECODE-SPAWN: a name declared in a function is that function's own variable.

Found on 2026-12-19 in a reputable-package sweep: a minified MCP server bundle held a schema
validator's base64 helper (``function h(e){let t=atob(e),...}``). Its ``t`` was followed by name
through the whole file, so a file writer hundreds of kilobytes on (``writeFileSync(e,t,...)``,
another function's parameter ``t``) "wrote decoded text" to ``e``, and an unrelated
``re.exec(e)`` (a regular expression, in a third function) "ran" it. The decode-and-spawn flow
now reads scopes strictly: a name given the value in its own declaration is not read, nor
followed, past the end of that declaration's block, when both readers of the brackets pair the
block alike (otherwise it stays in scope, as before). Each later declaration of the same name is
followed within its own scope, so a decoy helper declaring the name first does not hide a real
flow.

Every real shape stays detected: decode then spawn in one function, through a variable, a copy,
a helper that returns the decoded text, a promise chain, a closure, ``var`` hoisting, a
module-level value read inside a function, a decoded file written and run, base64, ``atob`` and
hex, with ``spawn``, ``execFile`` and the one-string ``exec`` / ``execSync`` forms.

Fixtures are synthetic and neutered: the decoded text is a fake value.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from skilltotal.file_index import FileIndex
from skilltotal.scanners.obfuscation import ObfuscationScanner

RULE = "ST-OBF-DECODE-SPAWN"
# base64 of "void 0" (inert), and its hex.
BLOB = "dm9pZCAw"
HEX = "766f69642030"

_HEAD = "const cp = require('child_process');\nconst fs = require('fs');\n"
# A validator's base64 check that declares `t` (and `r`, `n`) for itself, first in the file.
_DECOY = (
    "function vb(e){let t=atob(e),r=new Uint8Array(t.length);"
    "for(let n=0;n<t.length;n++)r[n]=t.charCodeAt(n);return r}\n"
)


def _fires(tmp_path: Path, content: str, name: str = "index.js") -> bool:
    (tmp_path / name).write_text(content, encoding="utf-8", newline="\n")
    result = ObfuscationScanner().scan(FileIndex.build(tmp_path))
    return any(f.id == RULE for f in result.findings)


FIRES = {
    "decode and spawn in one function": (
        "function run(b){const code=Buffer.from(b,'base64').toString();"
        "cp.spawn('node',['-e',code]);}\n"
        f"run('{BLOB}');\n"
    ),
    "decode inline in the spawn": (
        f"cp.spawnSync(process.execPath,['-e',Buffer.from('{BLOB}','base64').toString()]);\n"
    ),
    "atob through a variable into execFile": (
        f"function go(){{let s=atob('{BLOB}');cp.execFile('node',['-e',s]);}}\ngo();\n"
    ),
    "hex into the one-string execSync": (
        f"function go(){{const s=Buffer.from('{HEX}','hex').toString();"
        "cp.execSync('node -e ' + JSON.stringify(s));}\ngo();\n"
    ),
    "one-string exec with a template": (
        f"function go(){{const s=atob('{BLOB}');cp.exec(`node -e ${{s}}`);}}\ngo();\n"
    ),
    "a copy of the decoded value": (
        f"function go(){{const s=atob('{BLOB}');const c=s;cp.spawn('node',['-e',c]);}}\ngo();\n"
    ),
    "a helper that returns the decoded text": (
        "function dec(s){return Buffer.from(s,'base64').toString('utf8')}\n"
        f"function go(){{const c=dec('{BLOB}');cp.spawn('node',['-e',c]);}}\ngo();\n"
    ),
    "a promise chain": (
        f"Promise.resolve('{BLOB}').then(b=>cp.spawn('node',['-e',atob(b)]));\n"
    ),
    "a closure over the decoded value": (
        f"function make(b){{const p=atob(b);return ()=>cp.spawn('node',['-e',p]);}}\n"
        f"make('{BLOB}')();\n"
    ),
    "var hoisted out of a block": (
        f"function go(x){{if(x){{var p=atob('{BLOB}');}}cp.spawn('node',['-e',p]);}}\ngo(1);\n"
    ),
    "a module-level value read in a function": (
        f"const p=atob('{BLOB}');\nfunction go(){{cp.spawn('node',['-e',p]);}}\ngo();\n"
    ),
    "a decoded file written and run": (
        "function go(f){const t=Buffer.from('" + BLOB + "','base64');"
        "fs.writeFileSync(f,t);cp.spawn('node',[f]);}\ngo('stage.js');\n"
    ),
}


@pytest.mark.parametrize("shape", sorted(FIRES))
def test_real_decode_and_spawn_fires(tmp_path, shape):
    assert _fires(tmp_path, _HEAD + FIRES[shape])


@pytest.mark.parametrize("shape", sorted(FIRES))
def test_real_decode_and_spawn_fires_beside_a_decoy_that_declares_the_names(tmp_path, shape):
    assert _fires(tmp_path, _HEAD + _DECOY + FIRES[shape])
    assert _fires(tmp_path, _HEAD + FIRES[shape] + _DECOY)


DECOYED = {
    "the same name declared again": (
        f"function go(){{let t=atob('{BLOB}');let c=t;cp.spawn('node',['-e',c]);}}\ngo();\n"
    ),
    "the same name assigned with no declaration": (
        f"var t;\nfunction go(){{t=atob('{BLOB}');let c=t;cp.spawn('node',['-e',c]);}}\ngo();\n"
    ),
    "the same name written to a file that is run": (
        f"function go(e){{let t=atob('{BLOB}');fs.writeFileSync(e,t);cp.spawn('node',[e]);}}\n"
        "go('stage.js');\n"
    ),
    "the same name read by a launch in the decode's scope": (
        f"function go(){{let t=atob('{BLOB}');cp.spawn('node',['-e',t]);}}\ngo();\n"
    ),
}


@pytest.mark.parametrize("shape", sorted(DECOYED))
def test_a_decoy_declaring_the_same_name_hides_nothing(tmp_path, shape):
    # Before and after: the flow takes the decodes last first, so a decoy after the real code is
    # the one that holds the name first.
    assert _fires(tmp_path, _HEAD + _DECOY + DECOYED[shape])
    assert _fires(tmp_path, _HEAD + DECOYED[shape] + _DECOY)
    assert _fires(tmp_path, _HEAD + _DECOY + DECOYED[shape] + _DECOY)


@pytest.mark.parametrize(
    "between",
    [
        # A regex literal after `)` a lexer may take for a division, showing its `}` as code.
        "if(b) /}/.test(b);",
        "if(b) /[}]/.test(b);",
        "let q=b.length/2;if(q) /}/g.test(b);",
        "if(b){}\n/}/.test(b);",
        # Read as divisions by the lexer, so the regex's `}` shows as code in its view.
        "for await (const x of [b]) /}/.test(x);",
        "let r=b instanceof /}/;",
    ],
)
def test_a_block_whose_brackets_a_slash_may_hide_stays_in_scope(tmp_path, between):
    # A `/` in the decode's block: its brackets are not trusted to close it, so the name stays in
    # scope and the launch after the slash is still reached.
    content = _HEAD + (
        f"async function go(b){{let t=atob(b);{between}cp.spawn('node',['-e',t]);}}\n"
        f"go('{BLOB}');\n"
    )
    assert _fires(tmp_path, content)
    assert _fires(tmp_path, _HEAD + _DECOY + content[len(_HEAD):] + _DECOY)


# The 2026-12-19 shape, written fresh: a validator's base64 helper, then far on a lock-file
# writer whose parameter is also `t`, then a regular expression's `exec(e)` in a third function.
_WRITER = "function wl(e,t){try{return fs.writeFileSync(e,t,{flag:'wx'})}catch{return!1}}\n"
_REGEX_EXEC = (
    "const fence=/^`{3,}/;\n"
    "function head(e){let t=fence.exec(e)?.[0];if(t===void 0)return null;"
    "return e.slice(t.length)}\n"
)
_FILLER = "".join(f"function f{i}(e){{return e+{i}}}\n" for i in range(400))


def test_unrelated_functions_far_apart_in_a_bundle_are_not_paired(tmp_path):
    content = _HEAD + _DECOY + _FILLER + _WRITER + _FILLER + _REGEX_EXEC
    assert not _fires(tmp_path, content, "bundle.cjs")


def test_a_parameter_of_another_function_is_not_the_decoded_name(tmp_path):
    content = _HEAD + _DECOY + _FILLER + (
        "function shell(t){return cp.execSync('node -e ' + t)}\nshell('void 0');\n"
    )
    assert not _fires(tmp_path, content, "bundle.cjs")
