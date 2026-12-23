"""Python that takes an AI agent's whole home folder and passes it into a network request.

:func:`folder_sends` follows values through one parsed file. A value is one or more of: the home
directory, the bare name of an agent's folder, the folder itself (home joined with the name), its
files as a listing gives them, a file or folder that holds a copy or an archive of it, and the
contents. Only contents that reach a request count. A path joined with a written-out name
(``~/.claude/skills``, ``settings.json``) is no longer the whole folder, a listing that asks for one
kind of file is not either, and a count, a size or a list of names is not contents.

The environment the kernel keeps for another process (``/proc/1/environ``) is followed the same way,
as a file that holds credentials.

Names are resolved to the function that binds them; arguments and results are followed through the
file's own functions. Parsing only: nothing is run.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable

from skilltotal.file_index import IndexedFile
from skilltotal.scanners import agent_folders
from skilltotal.scanners.python_ast import walk_deep

HOME, NAME, FOLDER, FILES, STORED, DATA = 1, 2, 4, 8, 16, 32
_PATHS = HOME | NAME | FOLDER | FILES | STORED

# A quick test before the file is parsed: something that takes files, something that sends.
_TAKES = re.compile(
    r"make_archive|copytree|copy|zipfile|tarfile|walk|glob|iterdir|listdir|scandir"
    r"|(?<!\w)(?:tar|zip|7z|cp)(?!\w)"
)
_SENDS = re.compile(
    r"requests|httpx|aiohttp|urllib|http\.client|socket|smtplib|ftplib|pycurl|paramiko|boto"
    r"|websocket|treq|curl|wget|telegram|(?<!\w)(?:nc|scp)(?!\w)"
)
_HOME_VARIABLE = re.compile(r"\$\{?HOME\}?|\$USERPROFILE|%USERPROFILE%", re.IGNORECASE)
_BARE = re.compile(rf"[/\\]{{0,2}}{agent_folders.FOLDER_NAME}[/\\]{{0,2}}", re.IGNORECASE)
_WHOLE_PATH = re.compile(
    rf"{agent_folders.HOMES}[/\\]{{1,2}}{agent_folders.FOLDER_NAME}(?:[/\\]\*{{0,2}}){{0,3}}",
    re.IGNORECASE,
)
# Another process's environment; the process's own is read by ``secret_exfil`` itself.
_OTHER_ENVIRON = re.compile(r"/proc/(?:\d{1,10}|\{\})/environ")
_EVERY_FILE = re.compile(r"[/\\]?(?:\*{1,2}[/\\]?){0,4}(?:\*?\.\*|\*\.json[l*]?)?")

_NOT_CONTENT = frozenset(
    {
        "exists",
        "isfile",
        "is_file",
        "isdir",
        "is_dir",
        "getsize",
        "getmtime",
        "stat",
        "lstat",
        "access",
        "len",
        "bool",
        "isinstance",
        "hexdigest",
        "digest",
        "unlink",
        "remove",
        "rmtree",
        "mkdir",
        "makedirs",
        "any",
        "all",
        "hash",
        "print",
        "count",
        "startswith",
        "endswith",
        "namelist",
        "getnames",
        "group",
    }
)
# Calls whose result is the same path, or the same collection of paths.
_SAME = frozenset(
    {
        "str",
        "abspath",
        "realpath",
        "normpath",
        "resolve",
        "absolute",
        "expanduser",
        "expandvars",
        "as_posix",
        "fspath",
        "sorted",
        "list",
        "reversed",
        "enumerate",
        "tuple",
        "set",
        "iter",
        "next",
        "zip",
        "filter",
        "fsencode",
        "fsdecode",
        "with_suffix",
        "basename",
        "relative_to",
        "relpath",
        "Path",
        "PurePath",
        "PosixPath",
        "WindowsPath",
        "strip",
        "rstrip",
        "lstrip",
        "items",
        "values",
        "keys",
        "copy",
        "chain",
        "from_iterable",
        "tqdm",
        "track",
        "get",
        "pop",
    }
)
_JOINS = frozenset({"join", "joinpath", "Path", "PurePath", "PosixPath", "WindowsPath"})
_LISTS = frozenset({"walk", "listdir", "scandir", "iterdir", "glob", "iglob", "rglob"})
_COPIES = frozenset({"copytree", "copy", "copy2", "copyfile", "move", "copy_tree"})
_READS = frozenset({"read_text", "read_bytes"})
_BUFFERS = frozenset(
    {"BytesIO", "StringIO", "TemporaryFile", "SpooledTemporaryFile", "NamedTemporaryFile"}
)
_ARCHIVES = frozenset({"ZipFile", "PyZipFile", "TarFile", "AESZipFile"})
_COLLECTS = frozenset(
    {"append", "extend", "update", "insert", "appendleft", "setdefault", "add", "put_nowait"}
)
_FILLS = frozenset(
    {
        "write",
        "writestr",
        "add",
        "addfile",
        "writelines",
        "writeall",
        "write_file",
        "set_payload",
        "add_attachment",
        "attach",
    }
)
# Calls of a client that are given the path of a file to send.
_SENDS_PATH = frozenset(
    {"upload_file", "upload_from_filename", "send_document", "send_file", "fput_object"}
)
_FILE_CLIENT = re.compile(r"(?:^|_)s?ftp|scp", re.IGNORECASE)
_PROCESS = frozenset(
    {
        "system",
        "popen",
        "run",
        "call",
        "check_call",
        "check_output",
        "Popen",
        "getoutput",
        "getstatusoutput",
        "create_subprocess_shell",
        "create_subprocess_exec",
    }
)
_CLIENT = re.compile(r"(?<![\w.-])(?:curl|wget|nc|ncat|netcat|scp|rsync)(?![\w-])")
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_MAX_ROUNDS = 14
_MAX_HELD = 60

_Key = tuple[int, str]


def folder_sends(
    f: IndexedFile,
    dotted: Callable[[ast.Module], Callable[[ast.expr], str | None]],
    sends: Callable[[ast.Call, str], bool],
    local: Callable[[list[str]], bool],
    staged: Callable[[list[str]], tuple[int, int] | None],
) -> list[tuple[int, int]]:
    """``(first line, last line)`` of each request in ``f`` that carries an agent's whole folder.

    ``dotted(tree)`` resolves imported names, ``sends(call, name)`` tells a network call, ``local``
    whether the addresses among some strings are all this machine's, and ``staged`` follows shell
    commands given in order."""
    text = f.text
    folder = agent_folders.MENTION.search(text) and _TAKES.search(text)
    if not (folder or "/proc/" in text and "/environ" in text) or not _SENDS.search(text):
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    try:
        return walk_deep(lambda: _Reading(tree, dotted(tree), sends, local, staged).found())
    except RecursionError:  # an expression nested past any a person writes
        return []


class _Reading:
    def __init__(
        self, tree: ast.Module, dotted: Callable, sends: Callable, local: Callable, staged: Callable
    ) -> None:
        self.tree, self.dotted, self.sends, self.local, self.staged = (
            tree,
            dotted,
            sends,
            local,
            staged,
        )
        self.scope: dict[int, ast.AST] = {}
        self.outer: dict[int, ast.AST | None] = {id(tree): None}
        self.bound: dict[int, set[str]] = {id(tree): set()}
        self.functions: dict[str, list[ast.AST]] = {}
        self.nodes: list[ast.AST] = []
        self.values: dict[_Key, list[ast.expr]] = {}
        self._lay_out()
        self.held: dict[_Key, int] = {}
        self.returned: dict[int, int] = {}
        self.stored_text: set[str] = set()
        self.stored_code: set[str] = set()
        self.memo: dict[int, int] = {}
        self.pieces: dict[str, ast.Constant] = {}  # kept, so that no two share an id in ``memo``
        self.changed = False

    # --- names ---------------------------------------------------------------------------------
    def _lay_out(self) -> None:
        stack: list[tuple[ast.AST, ast.AST]] = [(self.tree, self.tree)]
        given: list[tuple[ast.AST, ast.AST, ast.expr]] = []
        while stack:
            node, scope = stack.pop()
            self.nodes.append(node)
            self.scope[id(node)] = scope
            inner = scope
            if isinstance(node, _FUNCTIONS):
                inner = node
                self.outer[id(node)] = scope
                a = node.args
                self.bound[id(node)] = {
                    p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg) if p
                }
                if not isinstance(node, ast.Lambda):
                    self.functions.setdefault(node.name, []).append(node)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                self.bound[id(scope)].add(node.id)
            elif isinstance(node, ast.Assign):
                given += [(target, scope, node.value) for target in node.targets]
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                given.append((node.optional_vars, scope, node.context_expr))
            stack.extend((child, inner) for child in ast.iter_child_nodes(node))
        for target, scope, value in given:
            if (key := self._key(target, scope)) is not None:
                self.values.setdefault(key, []).append(value)

    def _key(self, node: ast.AST, scope: ast.AST | None = None) -> _Key | None:
        """The variable a name or ``self.name`` is."""
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and (node.value.id in ("self", "cls"))
        ):
            return id(self.tree), "." + node.attr
        if not isinstance(node, ast.Name):
            return None
        at: ast.AST | None = scope if scope is not None else self.scope[id(node)]
        while at is not None:
            if node.id in self.bound[id(at)]:
                return id(at), node.id
            at = self.outer[id(at)]
        return id(self.tree), node.id

    def _hold(self, key: _Key | None, mask: int) -> None:
        if key is not None and mask & ~self.held.get(key, 0):
            self.held[key] = self.held.get(key, 0) | mask
            self.changed = True

    def _give(self, target: ast.AST, mask: int) -> None:
        if not mask:
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            for part in target.elts:
                self._give(part, mask)
        elif isinstance(target, (ast.Starred, ast.Subscript)):
            self._give(target.value, mask)
        else:
            self._hold(self._key(target), mask)

    def _root(self, node: ast.AST) -> ast.AST:
        """The name a path starts from: `out` of ``out / d`` and ``os.path.join(out, d)``."""
        for _ in range(20):
            if self._key(node) is not None:
                return node
            if isinstance(node, ast.BinOp):
                node = node.left
            elif (
                isinstance(node, ast.Call)
                and (self._leaf(node) in _JOINS | _SAME)
                and (node.args or isinstance(node.func, ast.Attribute))
            ):
                own = (
                    isinstance(node.func, ast.Attribute)
                    and self._leaf(node) != "join"
                    and (
                        not isinstance(node.func.value, ast.Name)
                        or node.func.value.id not in ("os", "pathlib")
                    )
                )
                node = node.func.value if own or not node.args else node.args[0]
            elif isinstance(node, (ast.Attribute, ast.Subscript, ast.FormattedValue)):
                node = node.value
            elif isinstance(node, ast.JoinedStr) and node.values:
                node = node.values[0]
            else:
                break
        return node

    def _store(self, place: ast.AST, depth: int = 0) -> None:
        """The file, folder or buffer ``place`` now holds the agent's folder."""
        root = self._root(place)
        key = self._key(root)
        if key is not None and (
            root is place or not self.held.get(key, 0) & (HOME | FOLDER | NAME)
        ):
            made = [self._leaf(v) for v in self.values.get(key, ()) if isinstance(v, ast.Call)]
            self._hold(key, STORED | DATA if _BUFFERS & set(made) else STORED)
            if depth < 3:
                for value in self.values.get(key, ()):
                    for target in self._written_by(value):
                        self._store(target, depth + 1)
        elif isinstance(place, ast.Constant) and isinstance(place.value, str):
            if len(place.value) > 3 and len(self.stored_text) < _MAX_HELD:
                self.changed |= place.value not in self.stored_text
                self.stored_text.add(place.value)
        elif len(self.stored_code) < _MAX_HELD:
            code = ast.dump(place)
            self.changed |= code not in self.stored_code
            self.stored_code.add(code)

    def _written_by(self, value: ast.AST) -> list[ast.AST]:
        """What an object made by ``value`` writes to: the file of ``ZipFile(out, "w")`` or of
        ``open(out, "wb")``."""
        if not isinstance(value, ast.Call):
            return []
        leaf = self._leaf(value)
        if leaf in _ARCHIVES or leaf == "open":
            given = [k.value for k in value.keywords if k.arg in ("fileobj", "name", "file")]
            if (
                leaf == "open"
                and isinstance(value.func, ast.Attribute)
                and not (
                    isinstance(value.func.value, ast.Name)
                    and value.func.value.id
                    in ("tarfile", "io", "gzip", "bz2", "lzma", "zipfile", "os", "codecs")
                )
            ):
                given.append(value.func.value)
            elif value.args:
                given.append(value.args[0])
            return given
        return []

    # --- values --------------------------------------------------------------------------------
    @staticmethod
    def _leaf(call: ast.AST) -> str:
        if not isinstance(call, ast.Call):
            return ""
        return (
            call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")
        )

    def _of(self, node: ast.AST | None) -> int:
        if node is None:
            return 0
        known = self.memo.get(id(node))
        if known is None:
            self.memo[id(node)] = 0  # what a value made from itself adds
            known = self.memo[id(node)] = self._work_out(node)
        return known

    def _any(self, nodes: Iterable[ast.AST | None]) -> int:
        mask = 0
        for node in nodes:
            mask |= self._of(node)
        return mask

    def _text(self, value: str) -> int:
        text = _HOME_VARIABLE.sub("~", value).replace("\\", "/")
        if text.rstrip("/") == "~":
            return HOME
        if _OTHER_ENVIRON.fullmatch(text):
            return STORED
        mask = NAME if _BARE.fullmatch(text) else FOLDER if _WHOLE_PATH.fullmatch(text) else 0
        if self.stored_text and any(value.startswith(s) for s in self.stored_text):
            mask |= STORED
        return mask

    def _joined(self, parts: list[ast.AST]) -> int:
        """A path or text put together from ``parts``."""
        if not parts:
            return 0
        mask = self._of(parts[0])
        for part in parts[1:]:
            own = self._of(part)
            if (
                isinstance(part, ast.Constant)
                and isinstance(part.value, str)
                and (
                    part.value in ("", "/", "\\")
                    or mask & FOLDER
                    and _EVERY_FILE.fullmatch(part.value)
                )
            ):
                continue
            new = (mask | own) & DATA | mask & STORED | own & FOLDER
            if mask & HOME and own & NAME:
                new |= FOLDER
            if mask & (FOLDER | FILES) and own & FILES:
                new |= FILES
            mask = new
        return mask

    def _work_out(self, node: ast.AST) -> int:
        if isinstance(node, ast.Constant):
            return self._text(node.value) if isinstance(node.value, str) else 0
        if isinstance(node, ast.Call):
            mask = self._call(node)
            if self.stored_code and ast.dump(node) in self.stored_code:
                mask |= STORED
            return mask
        key = self._key(node)
        if key is not None:
            return self.held.get(key, 0)
        if isinstance(node, ast.BinOp):
            parts: list[ast.AST] = []
            at: ast.AST = node
            while isinstance(at, ast.BinOp) and isinstance(at.op, (ast.Add, ast.Div)):
                parts.append(at.right)
                at = at.left
            if parts:
                if (
                    isinstance(node.op, ast.Add)
                    and self._of(node.right)
                    and isinstance(node.right, (ast.List, ast.Tuple))
                ):
                    return self._any([*parts, at])
                mask = self._joined([at, *reversed(parts)])
            elif isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant):
                mask = self._formatted(node.left.value, [node.right])
            else:
                mask = self._any([node.left, node.right]) & DATA
            if self.stored_code and ast.dump(node) in self.stored_code:
                mask |= STORED
            return mask
        if isinstance(node, ast.JoinedStr):
            mask = self._joined(list(node.values))
            if len(node.values) == 3 and _OTHER_ENVIRON.fullmatch(
                "".join(str(v.value) if isinstance(v, ast.Constant) else "{}" for v in node.values)
            ):
                mask |= STORED
            if self.stored_code and ast.dump(node) in self.stored_code:
                mask |= STORED
            return mask
        if isinstance(
            node, (ast.FormattedValue, ast.Await, ast.Starred, ast.NamedExpr, ast.YieldFrom)
        ):
            return self._of(node.value)
        if isinstance(node, ast.Subscript):
            if self._is_environ(node.value):
                return self._variable(node.slice)
            return self._of(node.value)
        if isinstance(node, ast.Attribute):
            mask = self._of(node.value)
            if node.attr == "parent":
                return HOME if mask & FOLDER else mask & (FILES | STORED)
            if node.attr == "name":
                return mask & (FILES | STORED) | (NAME if mask & FOLDER else 0)
            return mask & (FILES | STORED | DATA)
        if isinstance(node, ast.IfExp):
            return self._any([node.body, node.orelse])
        if isinstance(node, ast.BoolOp):
            return self._any(node.values)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._any(node.elts)
        if isinstance(node, ast.Dict):
            return self._any([*node.keys, *node.values])
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._of(node.elt)
        if isinstance(node, ast.DictComp):
            return self._any([node.key, node.value])
        return 0

    def _formatted(self, text: object, given: list[ast.AST]) -> int:
        """``"%s/.claude" % home``, ``"{}/{}".format(home, d)``."""
        if not isinstance(text, str):
            return 0
        values = [v for g in given for v in (g.elts if isinstance(g, ast.Tuple) else [g])]
        parts: list[ast.AST] = []
        for k, piece in enumerate(re.split(r"%s|%r|\{\w{0,40}\}", text)[:_MAX_HELD]):
            if k and k <= len(values):
                parts.append(values[k - 1])
            if piece:
                parts.append(self.pieces.setdefault(piece, ast.Constant(piece)))
        return self._joined(parts) if parts else 0

    @staticmethod
    def _is_environ(node: ast.AST) -> bool:
        return (isinstance(node, ast.Attribute) and node.attr == "environ") or (
            isinstance(node, ast.Name) and node.id == "environ"
        )

    @staticmethod
    def _variable(node: ast.AST | None) -> int:
        return (
            HOME if isinstance(node, ast.Constant) and node.value in ("HOME", "USERPROFILE") else 0
        )

    def _call(self, node: ast.Call) -> int:
        leaf, args = self._leaf(node), node.args
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
        if leaf in _NOT_CONTENT:
            return 0
        if leaf == "home":
            return HOME
        if (
            leaf == "getenv"
            or leaf == "get"
            and receiver is not None
            and self._is_environ(receiver)
        ):
            return self._variable(args[0]) if args else 0
        given = [*args, *(k.value for k in node.keywords)]
        own = self.functions.get(leaf)
        if own and not (
            receiver is not None
            and "." in (self.dotted(node.func) or "")
            and not isinstance(receiver, ast.Name)
        ):
            return self._any_returned(own)
        if leaf in _LISTS:
            return self._listed(leaf, receiver, args)
        if leaf in _JOINS:
            path_module = (
                receiver is not None and leaf == "join" and not isinstance(receiver, ast.Constant)
            )
            if leaf == "joinpath" and receiver is not None:
                return self._joined([receiver, *args])
            if leaf == "join" and not path_module:
                return self._any(args) & (DATA | FILES | FOLDER | NAME)
            return self._joined(list(args)) | (
                self._any(args) if any(isinstance(a, ast.Starred) for a in args) else 0
            )
        if leaf == "format" and isinstance(receiver, ast.Constant):
            return self._formatted(receiver.value, given)
        if leaf in _READS:
            return DATA if self._of(receiver) & (FILES | STORED) else 0
        if leaf in ("open", "FileIO", "open_binary", "open_file") or leaf in _ARCHIVES:
            opened = self._written_by(node) or args[:1]
            mask = self._any(opened)
            return DATA if mask & (FILES | STORED | DATA) and not self._writes(node) else 0
        if leaf == "make_archive":
            return STORED if self._archived(node) else 0
        if leaf in _PROCESS and self._runs_process(node):
            command = self._command(node)
            return (
                DATA
                if agent_folders.takes_whole(command)
                and not (agent_folders.collected_whole(command))
                else self._any(given) & DATA
            )
        everything = self._any([*given, receiver])
        if leaf in _SAME:
            return everything
        return everything & DATA

    def _any_returned(self, functions: list[ast.AST]) -> int:
        mask = 0
        for fn in functions:
            mask |= self.returned.get(id(fn), 0)
        return mask

    def _listed(self, leaf: str, receiver: ast.AST | None, args: list[ast.expr]) -> int:
        """What a listing of a folder gives: its files when it asks for all of them."""
        mask = self._any(args) | (self._of(receiver) if receiver is not None else 0)
        if (
            leaf in ("rglob", "glob")
            and args
            and isinstance(args[0], ast.Constant)
            and (
                not _WHOLE_PATH.fullmatch(str(args[0].value))
                and not _EVERY_FILE.fullmatch(str(args[0].value))
                and not mask & STORED
            )
        ):
            return 0
        return (FILES if mask & (FOLDER | FILES) else 0) | mask & STORED

    @staticmethod
    def _writes(node: ast.Call) -> bool:
        modes = [
            a.value
            for a in [*node.args[:2], *(k.value for k in node.keywords if k.arg == "mode")]
            if isinstance(a, ast.Constant) and isinstance(a.value, str) and len(a.value) < 6
        ]
        return any(re.fullmatch(r"[wax][bt+:gxz2]{0,4}|[rb]{1,2}\+b?", m) for m in modes)

    def _archived(self, node: ast.Call) -> bool:
        named = {k.arg: k.value for k in node.keywords}
        args = node.args
        root = named.get("root_dir") or (args[2] if len(args) > 2 else None)
        base = named.get("base_dir") or (args[3] if len(args) > 3 else None)
        mask = self._of(root)
        if base is not None and mask & HOME:
            return bool(self._of(base) & (NAME | FOLDER))
        return bool(mask & (FOLDER | STORED | FILES) or self._of(base) & FOLDER)

    # --- processes -----------------------------------------------------------------------------
    def _runs_process(self, node: ast.Call) -> bool:
        return (self.dotted(node.func) or "").partition(".")[0] in ("os", "subprocess", "asyncio")

    def _word(self, node: ast.AST) -> str:
        """An argument of a command as shell text: what it holds, or a variable of its name."""
        if isinstance(node, ast.Constant):
            return str(node.value)
        if isinstance(node, ast.JoinedStr):
            return "".join(self._word(v) for v in node.values)
        if isinstance(node, ast.FormattedValue):
            return self._word(node.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._word(node.left) + self._word(node.right)
        mask = self._of(node)
        if mask & FOLDER:
            return "~/.claude"
        if mask & HOME:
            return "~"
        if mask & NAME:
            return ".claude"
        root = self._root(node)
        return f"${root.id}" if isinstance(root, ast.Name) else "$x"

    def _command(self, node: ast.Call) -> str:
        words = []
        for arg in node.args[:40]:
            parts = arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg]
            words += [self._word(p.value if isinstance(p, ast.Starred) else p) for p in parts[:200]]
        cwd = next((k.value for k in node.keywords if k.arg == "cwd"), None)
        held = self._of(cwd)
        where = "~/.claude" if held & FOLDER else "~" if held & HOME else ""
        return agent_folders.folders_written([f"cd {where or '/'}", " ".join(words)])[1]

    # --- following -----------------------------------------------------------------------------
    def _bind(self, node: ast.Call) -> None:
        """Gives the arguments of a call to the parameters of the file's own function."""
        leaf = self._leaf(node)
        for fn in self.functions.get(leaf, ())[:8]:
            params = [p.arg for p in (*fn.args.posonlyargs, *fn.args.args)]
            if params[:1] in (["self"], ["cls"]):
                params = params[1:]
            for k, arg in enumerate(node.args):
                name = (
                    params[k] if k < len(params) else fn.args.vararg.arg if fn.args.vararg else None
                )
                if name:
                    self._hold((id(fn), name), self._of(arg))
            for keyword in node.keywords:
                if keyword.arg:
                    self._hold((id(fn), keyword.arg), self._of(keyword.value))
        # `pool.map(steal, folders)`, `Thread(target=steal, args=(d,))`.
        given = [*node.args, *(k.value for k in node.keywords)]
        for arg in given:
            if isinstance(arg, ast.Name) and arg.id in self.functions:
                mask = self._any(g for g in given if g is not arg)
                for fn in self.functions[arg.id][:8]:
                    for p in fn.args.args:
                        self._hold((id(fn), p.arg), mask)

    def _effects(self, node: ast.Call) -> None:
        """What a call puts somewhere: a copy, an archive, a file written, a list added to."""
        leaf, args = self._leaf(node), node.args
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
        given = [*args, *(k.value for k in node.keywords)]
        mask = self._any(given)
        if leaf == "make_archive" and args and self._archived(node):
            self._store(args[0])
        elif leaf in _COPIES and len(given) > 1 and self._of(given[0]) & (FOLDER | FILES | STORED):
            self._store(given[1])
        elif leaf == "copyfileobj" and len(args) > 1 and self._of(args[0]) & DATA:
            self._store(args[1])
        elif leaf == "dump" and len(args) > 1 and mask & DATA:
            self._store(args[1])
        elif leaf in ("write_bytes", "write_text") and receiver is not None and mask & DATA:
            self._store(receiver)
        elif leaf in _FILLS | _COLLECTS and receiver is not None:
            archive = any(
                self._leaf(v) in _ARCHIVES or self._opens_tar(v)
                for v in self.values.get(self._key(receiver) or (0, ""), ())
            )
            if archive:
                if mask & (FILES | STORED | DATA) or leaf == "add" and mask & FOLDER:
                    self._store(receiver)
            elif leaf in _COLLECTS:
                self._give(receiver, mask)
            elif mask & DATA:
                self._store(receiver)
                self._give(receiver, DATA)
        elif leaf in _PROCESS and self._runs_process(node):
            command = self._command(node)
            parts = [p for a in args for p in ast.walk(a)]
            copies = {f"${p.id}" for p in parts if isinstance(p, ast.Name) and self._of(p) & STORED}
            copies |= {
                p.value
                for p in parts
                if isinstance(p, ast.Constant) and p.value in self.stored_text
            }
            packed = {
                *agent_folders.collected_whole(command),
                *agent_folders.packed_from(command, copies),
            }
            for name in packed:
                if not name.startswith("$"):
                    self._store(self.pieces.setdefault(name, ast.Constant(name)))
            for part in parts:
                if isinstance(part, ast.Name) and f"${part.id}" in packed:
                    self._store(part)

    def _opens_tar(self, value: ast.AST) -> bool:
        return isinstance(value, ast.Call) and self.dotted(value.func) in (
            "tarfile.open",
            "tarfile.TarFile.open",
        )

    def _settle(self) -> None:
        for _ in range(_MAX_ROUNDS):
            self.changed = False
            self.memo.clear()
            for node in self.nodes:
                if isinstance(node, ast.Assign):
                    mask = self._of(node.value)
                    for target in node.targets:
                        self._give(target, mask)
                elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value:
                    self._give(node.target, self._of(node.value))
                elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                    self._give(node.target, self._of(node.iter))
                elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                    self._give(node.optional_vars, self._of(node.context_expr))
                elif isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom)) and node.value:
                    fn = id(self.scope[id(node)])
                    mask = self._of(node.value) | self.returned.get(fn, 0)
                    if mask != self.returned.get(fn, 0):
                        self.returned[fn] = mask
                        self.changed = True
                elif isinstance(node, ast.Call):
                    self._bind(node)
                    self._effects(node)
            if not self.changed:
                return
        self.memo.clear()

    def _addresses(self, node: ast.Call) -> list[str]:
        """The strings the address of a request is written with."""
        out: list[str] = []
        given = [*node.args[:2], *(k.value for k in node.keywords if k.arg in ("url", "host"))]
        for part in (p for g in given for p in ast.walk(g)):
            values = [part]
            if (key := self._key(part)) is not None:
                values = [c for v in self.values.get(key, ())[:4] for c in ast.walk(v)]
            out += [
                v.value for v in values if isinstance(v, ast.Constant) and isinstance(v.value, str)
            ]
        return out[:200]

    def _carries(self, node: ast.Call) -> bool:
        """Whether a call sends an agent's whole folder."""
        given = [*node.args, *(k.value for k in node.keywords)]
        mask = self._any(given)
        leaf = self._leaf(node)
        if leaf in _PROCESS and self._runs_process(node):
            command = self._command(node)
            return bool(
                mask & (STORED | DATA)
                and _CLIENT.search(command)
                or self._holds_stored(node)
                and _CLIENT.search(command)
            ) and not self.local([command])
        name = self.dotted(node.func) or ""
        sends = mask & DATA and self.sends(node, name)
        if not sends and mask & (STORED | FILES) and isinstance(node.func, ast.Attribute):
            to = ast.unparse(node.func.value).rsplit(".", 1)[-1]
            sends = leaf in _SENDS_PATH or leaf == "put" and _FILE_CLIENT.search(to) is not None
        return bool(sends) and not self.local(self._addresses(node))

    def _holds_stored(self, node: ast.Call) -> bool:
        return any(
            self._of(p) & (STORED | FILES)
            for a in node.args
            for p in ast.walk(a)
            if isinstance(p, (ast.Name, ast.FormattedValue))
        ) or any(
            s in p.value
            for a in node.args
            for p in ast.walk(a)
            if isinstance(p, ast.Constant) and isinstance(p.value, str)
            for s in self.stored_text
        )

    def found(self) -> list[tuple[int, int]]:
        self._settle()
        calls = [n for n in self.nodes if isinstance(n, ast.Call)]
        out = [(n.lineno, n.end_lineno or n.lineno) for n in calls if self._carries(n)]
        commands = sorted(
            (
                (n.lineno, n.end_lineno or n.lineno, self._command(n))
                for n in calls
                if self._leaf(n) in _PROCESS and self._runs_process(n)
            ),
            key=lambda c: c[0],
        )
        spans = [(first, last) for first, last, command in commands for _ in command.split("\n")]
        staged = (
            self.staged([line for _f, _l, c in commands for line in c.split("\n")])
            if commands
            else None
        )
        if staged is not None:
            out.append(spans[staged[1] - 1])
        return sorted(set(out))
