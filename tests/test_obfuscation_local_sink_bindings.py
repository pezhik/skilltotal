"""A code sink bound to a name declared inside a function counts in that function only.

`let $ = Function` (or a later entry of a declaration list, `let n = 1, $ = Function`) inside a
function body declares a variable of that function: outside it, `$` is another variable. A
minified bundle reuses one-letter names in every function, so reading such a binding file-wide
made a JIT compiler's `let $ = Function` turn a base64 helper's `U(Buffer.from(o, "base64"))`
(a different local `U`, a typed-array constructor) into decode-and-execute.

Every shape where a call can really reach the bound sink stays detected: the same function, an
inner function or arrow inside it, `var` hoisting within the function, a declaration at file
scope, an assignment with no declaration (an outer or global variable), and a copy of the local
name handed out to an undeclared one.

Fixtures are synthetic and neutered: the decoded text is a fake value.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from skilltotal.engine import analyze_directory
from skilltotal.models import Component

RULE = "ST-OBF-DECODE-EXEC"
# base64 of "void 0" (inert).
BLOB = "dm9pZCAw"


def _ids(root: Path, files: dict[str, str]) -> set[str]:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    report = analyze_directory(root, Component(name="x", type="directory", source=str(root)))
    return {f.id for f in report.findings}


FIRES = {
    "same function": (
        "function stage(b) {\n  const run = eval;\n  run(atob(b));\n}\n"
        f'stage("{BLOB}");\n'
    ),
    "later entry of a declaration list": (
        "function stage(b) {\n  let n = b.length, run = eval;\n  run(atob(b));\n}\n"
        f'stage("{BLOB}");\n'
    ),
    "later entry after a template and a string": (
        "function stage(b) {\n"
        '  let q = `id ${b.length}`, t = "x", run = Function;\n'
        "  run(atob(b))();\n}\n"
        f'stage("{BLOB}");\n'
    ),
    "later entry after a template with a line break": (
        "function stage(b) {\n"
        "  let q = `id\n${b.length}`, run = Function;\n"
        "  run(atob(b))();\n}\n"
        f'stage("{BLOB}");\n'
    ),
    "inner arrow function": (
        "function stage(b) {\n  const run = eval;\n"
        "  const go = (x) => {\n    run(atob(x));\n  };\n  go(b);\n}\n"
        f'stage("{BLOB}");\n'
    ),
    "inner function declaration": (
        "function stage(b) {\n  let run = eval;\n"
        "  function inner(x) {\n    return run(atob(x));\n  }\n  return inner(b);\n}\n"
        f'stage("{BLOB}");\n'
    ),
    "var hoisted out of a block": (
        "function stage(b) {\n  if (b) {\n    var run = eval;\n  }\n  run(atob(b));\n}\n"
        f'stage("{BLOB}");\n'
    ),
    "var read before its declaration": (
        "function stage(b) {\n  function later() {\n    return run(atob(b));\n  }\n"
        "  var run = eval;\n  return later();\n}\n"
        f'stage("{BLOB}");\n'
    ),
    "arrow function body": (
        "const stage = (b) => {\n  let run = eval;\n  run(atob(b));\n};\n"
        f'stage("{BLOB}");\n'
    ),
    "method body": (
        "class Stage {\n  go(b) {\n    const run = eval;\n    run(atob(b));\n  }\n}\n"
        f'new Stage().go("{BLOB}");\n'
    ),
    "declared at file scope": (
        "const run = eval;\n"
        f'function stage(b) {{\n  run(atob(b));\n}}\nstage("{BLOB}");\n'
    ),
    "declared in a block at file scope": (
        f"if (true) {{\n  var run = eval;\n}}\nrun(atob(\"{BLOB}\"));\n"
    ),
    "undeclared assignment inside a function": (
        "let run;\nfunction setup() {\n  run = eval;\n}\nsetup();\n"
        f'run(atob("{BLOB}"));\n'
    ),
    "implicit global inside a function": (
        "function setup() {\n  run = eval;\n}\nsetup();\n"
        f'run(atob("{BLOB}"));\n'
    ),
    "local name copied out to an outer one": (
        "let out;\nfunction setup() {\n  const e = eval;\n  out = e;\n}\nsetup();\n"
        f'out(atob("{BLOB}"));\n'
    ),
    "assignment after an ASI line break": (
        "function setup() {\n  let n = 1\n  run = eval\n}\nsetup();\n"
        f'run(atob("{BLOB}"));\n'
    ),
    "sequence after a declaration on a new line": (
        "function setup() {\n  let n = 1\n  n, run = eval\n}\nsetup();\n"
        f'run(atob("{BLOB}"));\n'
    ),
    "for head declaration": (
        "function setup() {\n  for (let i = 0, run = eval; i < 1; i++) run(atob(\""
        f'{BLOB}"));\n}}\nsetup();\n'
    ),
    "let as a plain name in sloppy code": (
        "function setup() {\n  let = 5, run = eval;\n}\nsetup();\n"
        f'run(atob("{BLOB}"));\n'
    ),
    "var in a for await loop": (
        "async function stage(xs, b) {\n  for await (const x of xs) {\n    var run = eval;\n"
        "  }\n  run(atob(b));\n}\n"
        f'stage([1], "{BLOB}");\n'
    ),
    "nested template before a block at file scope": (
        "function pad() {\n  return `${`{`}`;\n}\nif (true) {\n  var run = eval;\n}\n"
        f'run(atob("{BLOB}"));\n'
    ),
    "minified one line": (
        "var z=/x/g;function s(b){var n=b.length,r=Function;return r(atob(b))()}"
        f's("{BLOB}");\n'
    ),
}


@pytest.mark.parametrize("source", FIRES.values(), ids=FIRES.keys())
def test_a_call_the_bound_sink_reaches_fires(tmp_path: Path, source: str) -> None:
    assert RULE in _ids(tmp_path, {"stage.js": source})


# The shape behind the false positive, synthetic and minified onto one line (a regex literal on
# it, as in a bundle): a JIT compiler binds `U` to the Function constructor in its own body; a
# base64 helper in another function has a `U` of its own (a typed-array constructor) and calls
# it on decoded bytes.
CAPGO_SHAPE = (
    'function jit(a,b){let n=a.length,s=`// source\n${b}`,U=Function;return new U(...a,s)}'
    'var b64=function(){var Q=typeof Buffer==="function",'
    'G=/^[A-Za-z0-9+]*$/,'
    'U=typeof Uint8Array.from==="function"?Uint8Array.from.bind(Uint8Array):'
    'function(o){return new Uint8Array(o)},'
    'd=Q?function(o){return U(Buffer.from(o,"base64"))}:null;'
    'return{d:d,ok:G}}();\n'
)
# The same with the JIT binding as the first entry (`let $ = Function`) and its name read in
# another function, where it is another variable.
DOLLAR_SHAPE = (
    'class Doc{compile(){let $=Function,D=this.args;return new $(...D,this.body)}}'
    'var dec=function(){var $=function(o){return o.length},R=/=+$/;'
    'return function(o){return $(Buffer.from(o.replace(R,""),"base64"))}}();\n'
)
# The JIT shape alone: a compiler that builds a function from its own source text, nothing
# decoded.
JIT_ALONE = (
    "class Doc {\n"
    "  compile() {\n"
    "    let $ = Function, D = this.args;\n"
    '    return new $(...D, this.body.join("\\n"));\n'
    "  }\n"
    "}\n"
)


@pytest.mark.parametrize(
    "source", [CAPGO_SHAPE, DOLLAR_SHAPE, JIT_ALONE], ids=["capgo", "dollar", "jit-alone"]
)
def test_a_name_another_function_binds_to_a_sink_is_silent(tmp_path: Path, source: str) -> None:
    assert RULE not in _ids(tmp_path, {"sdk.js": source})
