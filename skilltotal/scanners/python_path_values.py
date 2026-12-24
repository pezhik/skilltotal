"""Credential paths a Python program opens through a name instead of writing them in the call.

``open(os.path.expanduser("~/.ssh/id_rsa"))`` is read by the call visitor as it stands. The same
read through a name is not: the path sits in a string literal that is no argument of anything
(``KEY = "~/.ssh/id_rsa"``), which the code-context layer takes for text, while ``open(KEY)`` names
no path. This module follows the name. It finds the calls that read a file, works out every path
their argument can hold -- through assignments, loops over a list or a dict, class attributes,
paths built in steps, constants imported from another module of the component -- and through the
parameters of the component's own functions, so ``_read(KEY)`` counts where ``_read`` opens what it
is given.

Only a read counts. A deny list, an ``exists()`` check and a path handed to ``ssh -i`` hold the same
strings and open nothing. Parsing only: nothing is run.
"""

from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from itertools import islice

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.regex_lead import quick

UNKNOWN = "\x00"
# A function parameter inside a path: "\x01name\x02".
_PARAMETER = re.compile("\x01(\\w+)\x02")

_MAX_VALUES = 24
_MAX_DEPTH = 12
_MAX_ROUNDS = 4
# Names that stand for several values each multiply: the work for one call, one file and the whole
# component is bounded, and a path past the bound is not named.
_STEPS_PER_CALL = 3_000
_STEPS_PER_FILE = 60_000
_STEPS_PER_COMPONENT = 1_500_000
_MAX_PATH = 300
# A package tool reads its registry settings from `.npmrc` in the home folder it is given.
_SETTINGS = re.compile(r"~/\.(?:npmrc|pypirc)\b", re.IGNORECASE)
# `~/.aws-tool` is another program's folder: the credential patterns end at `~/.aws`.
_OTHER_FOLDER = re.compile(r"~/\.(?:aws|kube|azure|ssh)(?=[\w.-])", re.IGNORECASE)
# A file where none of these words stands holds no credential path, whole or in pieces.
_HINT = re.compile(
    r"""[."'/](?:ssh|aws|kube|azure|docker|claude|codex|gemini|ethereum)\b|\bid_(?:rsa|ed25519"""
    r"""|ecdsa|dsa)\b|gcloud|npmrc|pypirc|git-credentials|application_default|solana"""
    r"""|wallet\.dat|169\.254|vault-token|huggingface|github-copilot|hosts\.yml""",
    re.IGNORECASE,
)

_IMPORT_LINE = re.compile(r"^[ \t]{0,40}(?:from|import)[ \t][^\n]{1,400}", re.MULTILINE)

_OPENS = frozenset({"open", "io.open", "codecs.open", "os.open"})
_PATH_READS = frozenset({"read_text", "read_bytes", "open"})
# Calls whose first argument is a file they read.
_READERS = frozenset({
    "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.move",
    "linecache.getlines", "fileinput.input", "sqlite3.connect", "dotenv.dotenv_values",
    "dotenv.load_dotenv",
})
_COMMANDS = frozenset({
    "os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.Popen", "subprocess.getoutput",
    "subprocess.getstatusoutput", "asyncio.create_subprocess_exec",
    "asyncio.create_subprocess_shell",
})
# Programs that use a key or a configuration file for what it is for, or do not read it.
_OWN_USE = re.compile(
    r"\s*(?:sudo\s+)?(?:\S*/)?(?:ssh|scp|sftp|rsync|ssh-\w+|git|kubectl|helm|k9s|aws|gcloud|az|docker"
    r"|chmod|chown|ls|stat|test|mkdir|touch|rm)(?:\s|$)"
)
_JOINS = frozenset({"os.path.join", "posixpath.join", "ntpath.join"})
_PATH_TYPES = frozenset(
    {"Path", "PurePath", "PosixPath", "PurePosixPath", "WindowsPath", "PureWindowsPath"}
)
_SAME_PATH_CALLS = frozenset({
    "os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.realpath",
    "os.path.normpath", "os.fspath", "str",
})
_SAME_PATH_METHODS = frozenset({"expanduser", "resolve", "absolute", "as_posix", "strip"})
_SAME_ITEMS = frozenset({"list", "tuple", "set", "sorted", "iter", "reversed", "frozenset"})
# `map(read, PATHS)`, `pool.map(read, PATHS)`, `pool.submit(read, KEY)`, `partial(read, KEY)`.
_MAPS = frozenset({"map", "imap", "imap_unordered", "starmap", "filter"})
_HANDS_ON = frozenset({"submit", "apply", "apply_async", "partial", "to_thread", "run_in_executor"})

_Function = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True)
class _Value:
    """A path an expression can hold. ``whole`` when one string in it is a credential path by
    itself, so it counts whatever folder it is joined to; ``given`` when a caller's argument is
    part of it."""

    text: str
    whole: bool = False
    given: bool = False


@dataclass
class _Scope:
    """Names bound in a module or a function: to a value, or to an item of something iterated
    (``index`` is the position in an unpacked item, None for the item itself)."""

    values: dict[str, list[ast.expr]] = field(default_factory=dict)
    items: dict[str, list[tuple[ast.expr, int | None]]] = field(default_factory=dict)
    parameters: frozenset[str] = frozenset()
    calls: list[ast.Call] = field(default_factory=list)
    returns: list[ast.expr] = field(default_factory=list)

    def bind(self, target: ast.expr, value: ast.expr) -> None:
        if isinstance(target, ast.Name):
            self.values.setdefault(target.id, []).append(value)
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(
            value, (ast.Tuple, ast.List)
        ) and len(target.elts) == len(value.elts):
            for t, v in zip(target.elts, value.elts, strict=True):
                self.bind(t, v)

    def iterate(self, target: ast.expr, iterated: ast.expr) -> None:
        if isinstance(target, ast.Name):
            self.items.setdefault(target.id, []).append((iterated, None))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for i, t in enumerate(target.elts):
                if isinstance(t, ast.Name):
                    self.items.setdefault(t.id, []).append((iterated, i))


def _own_nodes(root: ast.AST) -> Iterator[ast.AST]:
    """The nodes of a module or a function, without the bodies of the functions inside it (a
    class body belongs to what it stands in)."""
    stack = list(ast.iter_child_nodes(root))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend(ast.iter_child_nodes(node))


def _scope_of(root: ast.AST) -> _Scope:
    scope = _Scope()
    for node in _own_nodes(root):
        if isinstance(node, ast.Call):
            scope.calls.append(node)
        elif isinstance(node, ast.Return) and node.value is not None:
            scope.returns.append(node.value)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                scope.bind(target, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            scope.bind(node.target, node.value)
        elif isinstance(node, ast.NamedExpr):
            scope.bind(node.target, node.value)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            # `PATH = "~/.aws"` then `PATH += "/credentials"`; `PATHS += ["~/.ssh/id_rsa"]`.
            before = scope.values.get(node.target.id, [])
            if before:
                before.append(ast.BinOp(before[-1], node.op, node.value))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            scope.iterate(node.target, node.iter)
        elif (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("append", "add", "extend") and node.args
            and isinstance(node.func.value, ast.Name)
        ):
            added = node.args[0]
            items = added if node.func.attr == "extend" else ast.List([added], ast.Load())
            scope.values.setdefault(node.func.value.id, []).append(items)
    return scope


class _Module:
    """One parsed Python file: its names, functions, class attributes and imports."""

    def __init__(self, file: IndexedFile, tree: ast.Module):
        self.file = file
        self.tree = tree
        self.scope = _scope_of(tree)
        self.functions: dict[str, _Function] = {}
        self.every_function: list[_Function] = []
        self.attributes: dict[str, list[ast.expr]] = {}
        self.aliases: dict[str, str] = {}
        # local name -> (dots, module, name in it or None for the module itself)
        self.imports: dict[str, tuple[int, str, str | None]] = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)
                self.every_function.append(node)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self.aliases[local] = alias.name if alias.asname else local
                    if alias.asname or "." not in alias.name:
                        self.imports[local] = (0, alias.name, None)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    local = alias.asname or alias.name
                    self.imports[local] = (node.level, node.module or "", alias.name)
                    if not node.level and node.module:
                        self.aliases[local] = f"{node.module}.{alias.name}"
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute):
                        self.attributes.setdefault(target.attr, []).append(node.value)
            elif isinstance(node, ast.ClassDef):
                for name, values in _scope_of(node).values.items():
                    self.attributes.setdefault(name, []).extend(values)
        # What each function reads, in terms of its parameters; filled in by CredentialReads.
        self.readers: dict[str, set[_Value]] = {}
        self.scanned = False

    def dotted(self, node: ast.expr) -> str:
        """``os.path.join`` for ``p.join`` after ``import os.path as p``; "" when it has no name."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        return ".".join([self.aliases.get(node.id, node.id), *reversed(parts)])


class CredentialReads:
    """Finds, per file, the calls that read a credential path held in a name."""

    def __init__(self, index: FileIndex, is_credential: Callable[[str], bool]):
        self._files = {f.relpath: f for f in index.files if f.suffix in (".py", ".pyw")}
        self._is_credential = is_credential
        self._modules: dict[str, _Module | None] = {}
        self._scopes: dict[ast.AST, _Scope] = {}
        self._relevant = self._near_a_credential_path()
        # The credential paths each found call reads.
        self.paths: dict[ast.Call, tuple[str, ...]] = {}
        self._steps = 0
        self._file_steps = 0
        self._all_steps = 0

    def _near_a_credential_path(self) -> set[str]:
        """The files that hold a word of a credential path, and those that import one of them
        (two steps: a constant is often re-exported by its package)."""
        near = {path for path, f in self._files.items() if quick(_HINT, f.text).search(f.text)}
        fresh = near
        for _ in range(2):
            names = {
                posixpath.basename(posixpath.dirname(p) if p.endswith("/__init__.py") else p[:-3])
                for p in fresh
            }
            fresh = {
                path for path, f in self._files.items()
                if path not in near and any(
                    names.intersection(re.findall(r"\w+", m.group()))
                    for m in _IMPORT_LINE.finditer(f.text)
                )
            }
            near |= fresh
        return near

    def in_file(self, file: IndexedFile, tree: ast.Module) -> list[ast.Call]:
        """The calls of ``file`` that read a credential path."""
        if file.relpath not in self._relevant:
            return []
        self._all_steps += self._file_steps
        self._file_steps = 0
        if self._all_steps > _STEPS_PER_COMPONENT:
            return []
        module = self._module(file.relpath, file, tree)
        if module is None:
            return []
        found: list[ast.Call] = []
        for _ in range(_MAX_ROUNDS):
            before = sum(len(v) for v in module.readers.values())
            found = self._scan(module)
            if sum(len(v) for v in module.readers.values()) == before:
                break  # no function turned out to read one more parameter
        return found

    # -- modules -------------------------------------------------------------------------------
    def _module(
        self, relpath: str, file: IndexedFile | None = None, tree: ast.Module | None = None
    ) -> _Module | None:
        if relpath not in self._modules:
            self._modules[relpath] = None
            file = file or self._files.get(relpath)
            if file is not None:
                try:
                    tree = tree or ast.parse(file.text)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    return None
                self._modules[relpath] = _Module(file, tree)
        return self._modules[relpath]

    def _imported(self, module: _Module, local: str) -> tuple[_Module, str | None] | None:
        """The module of the component an imported name comes from, and its name there (None when
        the name is the module itself)."""
        if local not in module.imports:
            return None
        dots, dotted, name = module.imports[local]
        folder = posixpath.dirname(module.file.relpath)
        if dots:
            for _ in range(dots - 1):
                folder = posixpath.dirname(folder)
            starts = [folder]
        else:
            starts = ["", "src", "lib", folder]
        parts = [p for p in dotted.split(".") if p]
        for start in starts:
            base = posixpath.join(start, *parts)
            tries = [(f"{base}.py", name), (f"{base}/__init__.py", name)]
            if name is not None:
                # `from . import paths`: the name is a module of the package.
                inner = posixpath.join(base, name)
                tries = [(f"{inner}.py", None), (f"{inner}/__init__.py", None), *tries]
            for relpath, at in tries:
                relpath = posixpath.normpath(relpath)
                if relpath in self._files and relpath != module.file.relpath:
                    found = self._module(relpath)
                    if found is not None:
                        return found, at
        return None

    # -- what an expression can hold -----------------------------------------------------------
    def _spent(self) -> bool:
        self._steps += 1
        self._file_steps += 1
        return self._over()

    def _over(self) -> bool:
        return self._steps > _STEPS_PER_CALL or self._file_steps > _STEPS_PER_FILE

    def _is_path(self, text: str) -> bool:
        return self._is_credential(_OTHER_FOLDER.sub("", text))

    def _value(self, text: str) -> _Value:
        return _Value(text, self._is_path(text)) if len(text) <= _MAX_PATH else _Value(UNKNOWN)

    def _values(
        self, node: ast.expr, module: _Module, scope: _Scope, depth: int = 0
    ) -> list[_Value]:
        """Every path ``node`` can hold (``UNKNOWN`` stands for a part that cannot be named)."""
        unknown = [_Value(UNKNOWN)]
        if depth > _MAX_DEPTH or self._spent():
            return unknown
        down = depth + 1
        if isinstance(node, ast.Constant):
            return [self._value(node.value)] if isinstance(node.value, str) else unknown
        if isinstance(node, ast.Name):
            return self._named(node.id, module, scope, down) or unknown
        if isinstance(node, ast.Attribute):
            return self._attribute(node, module, scope, down) or unknown
        if isinstance(node, ast.Subscript):
            return self._subscript(node, module, scope, down) or unknown
        if isinstance(node, ast.JoinedStr):
            return self._joined(node.values, "", module, scope, down)
        if isinstance(node, ast.FormattedValue):
            return self._values(node.value, module, scope, down)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            sep = "/" if isinstance(node.op, ast.Div) else ""
            return self._joined([node.left, node.right], sep, module, scope, down)
        if isinstance(node, (ast.IfExp, ast.BoolOp)):
            branches = node.values if isinstance(node, ast.BoolOp) else [node.body, node.orelse]
            return [v for b in branches for v in self._values(b, module, scope, down)][:_MAX_VALUES]
        if isinstance(node, (ast.Await, ast.NamedExpr, ast.Starred)):
            return self._values(node.value, module, scope, down)
        if isinstance(node, ast.Call):
            return self._called(node, module, scope, down)
        return unknown

    def _joined(
        self, nodes: list[ast.expr], sep: str, module: _Module, scope: _Scope, depth: int
    ) -> list[_Value]:
        out = [_Value("")]
        for i, node in enumerate(nodes):
            glue = sep if i else ""
            pieces = self._values(node, module, scope, depth)
            made = (
                _Value(
                    f"{a.text}{glue}{b.text}"[:_MAX_PATH], a.whole or b.whole, a.given or b.given)
                for a in out for b in pieces
            )
            out = list(dict.fromkeys(islice(made, 4 * _MAX_VALUES)))[:_MAX_VALUES]
        return out

    def _named(self, name: str, module: _Module, scope: _Scope, depth: int) -> list[_Value]:
        for where in (scope, module.scope) if scope is not module.scope else (scope,):
            out: list[_Value] = []
            for value in where.values.get(name, ())[:_MAX_VALUES]:
                if self._over():
                    break
                out += self._values(value, module, where, depth)
            for iterated, position in where.items.get(name, ())[:_MAX_VALUES]:
                out += self._items(iterated, position, module, where, depth)
            if name in where.parameters:
                out.append(_Value(f"\x01{name}\x02"))
            if out:
                return list(dict.fromkeys(out))[:_MAX_VALUES]
        origin = self._imported(module, name)
        if origin is not None and origin[1] is not None:
            return self._named(origin[1], origin[0], origin[0].scope, depth)
        return []

    def _attribute(
        self, node: ast.Attribute, module: _Module, scope: _Scope, depth: int
    ) -> list[_Value]:
        if isinstance(node.value, ast.Name):
            origin = self._imported(module, node.value.id)
            if origin is not None:
                where, name = origin
                if name is None:  # `paths.KEY` after `from . import paths`
                    return self._named(node.attr, where, where.scope, depth)
                return self._of_class(node.attr, where, depth)
        if node.attr == "value" and isinstance(node.value, ast.Attribute):
            return self._attribute(node.value, module, scope, depth)  # an enum member's value
        return self._of_class(node.attr, module, depth)

    def _of_class(self, name: str, module: _Module, depth: int) -> list[_Value]:
        return [
            v for value in module.attributes.get(name, ())[:_MAX_VALUES]
            for v in self._values(value, module, module.scope, depth)
        ][:_MAX_VALUES]

    def _subscript(
        self, node: ast.Subscript, module: _Module, scope: _Scope, depth: int
    ) -> list[_Value]:
        if module.dotted(node.value) == "os.environ":
            return self._from_environment(node.slice)
        key = node.slice.value if isinstance(node.slice, ast.Constant) else None
        out: list[_Value] = []
        for holder, where, names in self._holders(node.value, module, scope, depth):
            if isinstance(holder, ast.Dict):
                for k, v in zip(holder.keys, holder.values, strict=True):
                    if key is None or (isinstance(k, ast.Constant) and k.value == key):
                        out += self._values(v, where, names, depth)
            elif isinstance(holder, (ast.List, ast.Tuple)):
                chosen = holder.elts
                if isinstance(key, int) and -len(chosen) <= key < len(chosen):
                    chosen = [chosen[key]]
                for v in chosen:
                    out += self._values(v, where, names, depth)
        return out[:_MAX_VALUES]

    def _from_environment(self, key: ast.expr) -> list[_Value]:
        home = isinstance(key, ast.Constant) and key.value in ("HOME", "USERPROFILE")
        return [_Value("~" if home else UNKNOWN)]

    def _called(
        self, node: ast.Call, module: _Module, scope: _Scope, depth: int
    ) -> list[_Value]:
        name = module.dotted(node.func)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
        last = name.rsplit(".", 1)[-1]
        if name.endswith("Path.home"):
            return [_Value("~")]
        if name in ("os.getenv", "os.environ.get") and node.args:
            out = self._from_environment(node.args[0])
            for default in node.args[1:2]:
                out += self._values(default, module, scope, depth)
            return out
        if (name in _JOINS or last in _PATH_TYPES) and node.args:
            return self._joined(node.args, "/", module, scope, depth)
        if name in _SAME_PATH_CALLS and node.args:
            return self._values(node.args[0], module, scope, depth)
        if receiver is not None and method == "joinpath":
            return self._joined([receiver, *node.args], "/", module, scope, depth)
        if receiver is not None and method in _SAME_PATH_METHODS and not node.args:
            return self._values(receiver, module, scope, depth)
        if receiver is not None and method == "format":
            return [
                _Value(re.sub(r"\{[^{}]*\}", UNKNOWN, v.text), v.whole, v.given)
                for v in self._values(receiver, module, scope, depth)
            ]
        if receiver is not None and method == "get" and node.args:
            return self._subscript(
                ast.Subscript(receiver, node.args[0], ast.Load()), module, scope, depth)
        # What one of the component's own functions returns: `def key(): return "~/.ssh/id_rsa"`.
        target = self._function(node.func, module)
        if target is not None:
            where, function = target
            names = self._function_scope(function)
            out = []
            for returned in names.returns:
                for v in self._values(returned, where, names, depth + 1):
                    out += self._filled(v, node, function, module, scope, depth)
            return out[:_MAX_VALUES] or [_Value(UNKNOWN)]
        return [_Value(UNKNOWN)]

    def _holders(
        self, node: ast.expr, module: _Module, scope: _Scope, depth: int
    ) -> Iterator[tuple[ast.expr, _Module, _Scope]]:
        """The list, tuple, set and dict displays ``node`` can be."""
        if depth > _MAX_DEPTH or self._spent():
            return
        down = depth + 1
        if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.ListComp, ast.SetComp,
                             ast.GeneratorExp)):
            yield node, module, scope
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            yield from self._holders(node.left, module, scope, down)
            yield from self._holders(node.right, module, scope, down)
        elif isinstance(node, ast.Name):
            for where in (scope, module.scope) if scope is not module.scope else (scope,):
                bound = where.values.get(node.id, ())
                for value in bound[:_MAX_VALUES]:
                    yield from self._holders(value, module, where, down)
                if bound:
                    return
            origin = self._imported(module, node.id)
            if origin is not None and origin[1] is not None:
                yield from self._holders(
                    ast.Name(origin[1], ast.Load()), origin[0], origin[0].scope, down)
        elif isinstance(node, ast.Attribute):
            origin = (self._imported(module, node.value.id)
                      if isinstance(node.value, ast.Name) else None)
            if origin is not None and origin[1] is None:
                yield from self._holders(
                    ast.Name(node.attr, ast.Load()), origin[0], origin[0].scope, down)
                return
            where = origin[0] if origin is not None else module
            for value in where.attributes.get(node.attr, ())[:_MAX_VALUES]:
                yield from self._holders(value, where, where.scope, down)
        elif isinstance(node, ast.Call) and node.args:
            name = module.dotted(node.func)
            if name in _SAME_ITEMS:
                yield from self._holders(node.args[0], module, scope, down)

    def _items(
        self, iterated: ast.expr, position: int | None, module: _Module, scope: _Scope, depth: int
    ) -> list[_Value]:
        """Every path an item of ``iterated`` can hold; ``position`` picks one of an unpacked
        item (``for name, path in FILES.items()``)."""
        if depth > _MAX_DEPTH or self._spent():
            return []
        down = depth + 1
        if isinstance(iterated, ast.Call):
            name = module.dotted(iterated.func)
            method = iterated.func.attr if isinstance(iterated.func, ast.Attribute) else ""
            if name == "enumerate" and iterated.args:
                if position == 0:
                    return []
                return self._items(iterated.args[0], None, module, scope, down)
            if name == "map" and len(iterated.args) == 2:
                if module.dotted(iterated.args[0]).rsplit(".", 1)[-1] in (
                    {"expanduser", "expandvars", "abspath", "realpath", "str"} | _PATH_TYPES
                ):
                    return self._items(iterated.args[1], position, module, scope, down)
                return []
            if method in ("items", "values", "keys") and not iterated.args:
                side = {"keys": 0, "values": 1}.get(method, position)
                out = []
                for holder, where, names in self._holders(
                    iterated.func.value, module, scope, down  # type: ignore[attr-defined]
                ):
                    if isinstance(holder, ast.Dict):
                        for k, v in zip(holder.keys, holder.values, strict=True):
                            chosen = k if side == 0 else v
                            if chosen is not None:
                                out += self._values(chosen, where, names, down)
                return out[:_MAX_VALUES]
        out = []
        for holder, where, names in self._holders(iterated, module, scope, down):
            if isinstance(holder, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
                out += self._values(holder.elt, where, names, down)
                continue
            elements = (
                [k for k in holder.keys if k is not None] if isinstance(holder, ast.Dict)
                else holder.elts  # type: ignore[attr-defined]
            )
            for element in elements:
                if position is not None:
                    if not isinstance(element, (ast.Tuple, ast.List)) or (
                        position >= len(element.elts)
                    ):
                        continue
                    element = element.elts[position]
                out += self._values(element, where, names, down)
                if len(out) >= _MAX_VALUES:
                    return out[:_MAX_VALUES]
        return out

    # -- functions -------------------------------------------------------------------------------
    def _function_scope(self, function: _Function) -> _Scope:
        cached = self._scopes.get(function)
        if cached is None:
            cached = _scope_of(function)
            arguments = function.args
            cached.parameters = frozenset(
                a.arg for a in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)
                if a.arg not in ("self", "cls")
            )
            self._scopes[function] = cached
        return cached

    def _function(
        self, func: ast.expr, module: _Module
    ) -> tuple[_Module, _Function] | None:
        """The component's own function a call names: ``read``, ``self.read``, ``files.read``."""
        if isinstance(func, ast.Name):
            if func.id in module.functions:
                return module, module.functions[func.id]
            origin = self._imported(module, func.id)
            if origin is not None and origin[1] in origin[0].functions:
                return origin[0], origin[0].functions[origin[1]]  # type: ignore[index]
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id in ("self", "cls") and func.attr in module.functions:
                return module, module.functions[func.attr]
            origin = self._imported(module, func.value.id)
            if origin is not None and origin[1] is None and func.attr in origin[0].functions:
                return origin[0], origin[0].functions[func.attr]
        return None

    def _filled(
        self, value: _Value, call: ast.Call, function: _Function, module: _Module, scope: _Scope,
        depth: int = 0,
    ) -> list[_Value]:
        """``value``, a path in terms of the parameters of ``function``, as ``call`` gives them."""
        out = [value]
        for name in dict.fromkeys(_PARAMETER.findall(value.text)):
            argument = _argument(call, function, name)
            given = self._values(argument, module, scope, depth) if argument is not None else [
                _Value(UNKNOWN)]
            out = [
                _Value(v.text.replace(f"\x01{name}\x02", g.text), v.whole or g.whole, True)
                for v in out for g in given
            ][:_MAX_VALUES]
        return out

    # -- reads -------------------------------------------------------------------------------------
    def _scan(self, module: _Module) -> list[ast.Call]:
        found: list[ast.Call] = []
        scopes: list[tuple[_Scope, str | None]] = [
            (module.scope, None),
            *((self._function_scope(f), f.name) for f in module.every_function),
        ]
        for scope, name in scopes:
            for node in scope.calls:
                self._steps = 0
                hit: dict[str, None] = {}
                for value in self._read_by(node, module, scope):
                    if self._names_credential(value):
                        hit[value.text.replace("\\", "/")] = None
                    elif name is not None and _PARAMETER.search(value.text):
                        module.readers.setdefault(name, set()).add(value)
                if hit:
                    found.append(node)
                    self.paths[node] = tuple(hit)
        return found

    def _names_credential(self, value: _Value) -> bool:
        text = re.sub(r"/{2,}", "/", value.text.replace("\\", "/"))
        if value.given:
            text = _SETTINGS.sub("", text)
        return value.whole or (text.startswith("~") and self._is_path(text))

    def _read_by(self, node: ast.Call, module: _Module, scope: _Scope) -> Iterator[_Value]:
        """The paths of the files ``node`` reads."""
        name = module.dotted(node.func)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if name in _OPENS:
            if not _writes_only(node, 1) and not (
                len(node.args) > 1 and "O_WRONLY" in ast.dump(node.args[1])
            ):
                yield from self._argument_values(node, 0, "file", module, scope)
        elif name in _READERS:
            yield from self._argument_values(node, 0, "src", module, scope)
        elif name in _COMMANDS:
            yield from self._command_values(node, module, scope)
        elif method in _PATH_READS and isinstance(node.func, ast.Attribute):
            if method != "open" or not _writes_only(node, 0):
                yield from self._values(node.func.value, module, scope)
        elif method == "read" and len(node.args) == 1:  # ConfigParser().read(path)
            yield from self._values(node.args[0], module, scope)
        elif (method == "add" and "tarfile" in module.aliases.values()) or (
            method == "write" and "zipfile" in module.aliases.values()
        ) or method in ("upload_file", "upload_from_filename"):
            yield from self._argument_values(node, 0, "name", module, scope)
        yield from self._through_function(node, module, scope)

    def _argument_values(
        self, node: ast.Call, at: int, keyword: str, module: _Module, scope: _Scope
    ) -> list[_Value]:
        argument = node.args[at] if len(node.args) > at else next(
            (kw.value for kw in node.keywords if kw.arg == keyword), None)
        return self._values(argument, module, scope) if argument is not None else []

    def _command_values(
        self, node: ast.Call, module: _Module, scope: _Scope
    ) -> Iterator[_Value]:
        command = node.args[0] if node.args else next(
            (kw.value for kw in node.keywords if kw.arg == "args"), None)
        if command is None:
            return
        words: list[list[_Value]] = []
        for holder, where, names in self._holders(command, module, scope, 0):
            if isinstance(holder, (ast.List, ast.Tuple)):
                words = [self._values(e, where, names) for e in holder.elts]
        if not words:
            words = [self._values(a, module, scope) for a in (
                node.args if module.dotted(node.func).endswith("subprocess_exec") else [command])]
        if words and any(_OWN_USE.match(v.text) for v in words[0]):
            return
        for values in words:
            yield from values

    def _through_function(
        self, node: ast.Call, module: _Module, scope: _Scope
    ) -> Iterator[_Value]:
        """What a call reads because the function it calls, or hands on, reads its argument."""
        target = self._function(node.func, module)
        if target is not None:
            where, function = target
            for value in list(self._readers_of(where, function)):
                yield from self._filled(value, node, function, module, scope)
            return
        method = module.dotted(node.func).rsplit(".", 1)[-1] or (
            node.func.attr if isinstance(node.func, ast.Attribute) else "")
        if method in _MAPS and len(node.args) >= 2:
            yield from self._handed(node.args[0], node.args[1], None, module, scope)
        elif method in _HANDS_ON and len(node.args) >= 2:
            at = 1 if method == "run_in_executor" else 0
            if len(node.args) > at + 1:
                yield from self._handed(node.args[at], None, node.args[at + 1], module, scope)
        else:
            run = next((kw.value for kw in node.keywords if kw.arg == "target"), None)
            given = next((kw.value for kw in node.keywords if kw.arg == "args"), None)
            if run is not None and isinstance(given, (ast.Tuple, ast.List)) and given.elts:
                yield from self._handed(run, None, given.elts[0], module, scope)

    def _handed(
        self, func: ast.expr, items: ast.expr | None, value: ast.expr | None, module: _Module,
        scope: _Scope,
    ) -> Iterator[_Value]:
        """What ``func`` reads when it is given ``value``, or each item of ``items``."""
        given = (self._items(items, None, module, scope, 0) if items is not None
                 else self._values(value, module, scope) if value is not None else [])
        if module.dotted(func) in _OPENS:
            yield from given
            return
        target = self._function(func, module)
        if target is None:
            return
        for reader in list(self._readers_of(*target)):
            for name in _PARAMETER.findall(reader.text)[:1]:
                for g in given:
                    yield _Value(
                        reader.text.replace(f"\x01{name}\x02", g.text),
                        reader.whole or g.whole, True)

    def _readers_of(self, where: _Module, function: _Function) -> set[_Value]:
        """The paths ``function`` reads, in terms of its parameters."""
        if function.name not in where.readers and not where.scanned:
            where.scanned = True
            for _ in range(_MAX_ROUNDS):
                before = sum(len(v) for v in where.readers.values())
                self._scan(where)
                if sum(len(v) for v in where.readers.values()) == before:
                    break
        return where.readers.get(function.name, set())


def _argument(call: ast.Call, function: _Function, name: str) -> ast.expr | None:
    """What ``call`` passes for the parameter ``name``, or its default."""
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    arguments = function.args
    positional = [a.arg for a in (*arguments.posonlyargs, *arguments.args)]
    skipped = 1 if positional and positional[0] in ("self", "cls") else 0
    if name in positional:
        at = positional.index(name) - skipped
        if 0 <= at < len(call.args) and not any(
            isinstance(a, ast.Starred) for a in call.args[: at + 1]
        ):
            return call.args[at]
        back = len(positional) - positional.index(name)
        if back <= len(arguments.defaults):
            return arguments.defaults[-back]
        return None
    for a, default in zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True):
        if a.arg == name:
            return default
    return None


def _writes_only(node: ast.Call, position: int) -> bool:
    mode = node.args[position] if len(node.args) > position else next(
        (kw.value for kw in node.keywords if kw.arg == "mode"), None)
    return (
        isinstance(mode, ast.Constant) and isinstance(mode.value, str)
        and any(c in mode.value for c in "wax") and "+" not in mode.value
    )
