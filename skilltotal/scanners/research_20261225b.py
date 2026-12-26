"""More shapes from the 2026-12-25 research (registry malware write-ups).

Every rule here reports a flow, and a finding needs every link of it. Where the parts are in the
package but the link between them is not shown, the rule leaves a needs_review note instead.

* ``ST-NPM-INSTALL-HOSTNAME-DNS-LABEL``: code npm runs at install puts the host name and a literal
  domain into the argument of one DNS lookup (``<hostname>.oob.example``).
* ``ST-NPM-INSTALL-HOSTNAME-URL-BEACON``: code npm runs at install puts the host name into the
  address, query or body of an HTTP request.
* ``ST-NPM-LOAD-TIME-RAW-IP-CALLBACK``: a request to a bare public IP address with a port that
  runs when the package is installed or loaded: at the top level of an install script or of a file
  the entry point loads, or in a function such a file calls at once.
* ``ST-PY-SETUP-HELPER-HOST-BEACON`` / ``ST-PY-SETUP-HELPER-DEVTCP-SHELL``: a ``setup.py`` that
  overrides an install command and runs code of a local module (its body on import, or a function
  it calls) that reads the user or host name and makes a request, or opens a ``/dev/tcp`` shell.
* ``ST-PTH-IMPORTED-DECODE-EXEC``: a ``.pth`` line runs code of a module of the package that
  decodes a blob and passes it to exec or eval.
* ``ST-GEM-EXTCONF-DOWNLOAD-PERSIST``: a gem's ``extconf.rb`` (or a file it loads) writes a
  download to a path and names that path in a systemd unit or a cron entry.
* ``ST-CS-TEMP-EXE-DROP-LAUNCH``: C# code downloads an executable from a raw-content host (or from
  an address it decrypts) to the Temp folder, and code of the package starts that file.

Detection reads text and parses Python; nothing is run or imported.
"""

from __future__ import annotations

import ast
import itertools
import json
import posixpath
import re

from skilltotal.file_index import FileIndex, IndexedFile, is_example_path, is_test_path
from skilltotal.models import Capability, Evidence, NeedsReview, Severity, ThreatClass
from skilltotal.scanners.alias_views import alias_view, read_again
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.npm_install_threats import _public_ipv4
from skilltotal.scanners.pypi_malware import _BEACON_SEND, _CMDCLASS, _HOST_FINGERPRINT

R_DNS_LABEL = "ST-NPM-INSTALL-HOSTNAME-DNS-LABEL"  # nosec B105 - rule id, not a credential
R_URL_BEACON = "ST-NPM-INSTALL-HOSTNAME-URL-BEACON"  # nosec B105 - rule id, not a credential
R_RAW_IP = "ST-NPM-LOAD-TIME-RAW-IP-CALLBACK"  # nosec B105 - rule id, not a credential
R_SETUP_BEACON = "ST-PY-SETUP-HELPER-HOST-BEACON"  # nosec B105 - rule id, not a credential
R_SETUP_DEVTCP = "ST-PY-SETUP-HELPER-DEVTCP-SHELL"  # nosec B105 - rule id, not a credential
R_PTH_IMPORT = "ST-PTH-IMPORTED-DECODE-EXEC"  # nosec B105 - rule id, not a credential
R_GEM_PERSIST = "ST-GEM-EXTCONF-DOWNLOAD-PERSIST"  # nosec B105 - rule id, not a credential
R_CS_DROP = "ST-CS-TEMP-EXE-DROP-LAUNCH"  # nosec B105 - rule id, not a credential

_MAX_EVIDENCE = 4
# Work limits for one file. A scanned package chooses its own text, so nothing here may grow
# faster than the file does.
_MAX_CALLS = 300
_MAX_NAMES = 200
_MAX_ARROWS = 2000
_MAX_REQUIRES = 400
_MAX_IMPORTERS = 200
_JS = (".js", ".cjs", ".mjs")
_ID = r"[A-Za-z_$][\w$]{0,60}"
Place = tuple[str, int]

# --- reading JavaScript ---------------------------------------------------------------------------
_BRACKET = re.compile(r"[()\[\]{}]")
_STOP = re.compile(r"[()\[\]{};,\n]")
_OPEN, _SHUT = "([{", ")]}"
_FUNC = re.compile(r"=>|(?<![\w$.])function(?![\w$])")
_ARROW = re.compile(r"=>")
_IDENT = re.compile(rf"(?<![\w$.])({_ID})(?![\w$])")
_IDENT_USE = re.compile(rf"(?<![\w$.])({_ID})(?![\w$])\s{{0,3}}(:?)")
_NOT_NAMES = frozenset({
    "true", "false", "null", "undefined", "new", "await", "const", "let", "var", "typeof", "void",
    "return", "this", "function", "async", "if", "else", "require", "process", "console", "os",
    "JSON", "String", "Buffer", "encodeURIComponent", "URLSearchParams",
})
_CTRL_TAIL = re.compile(r"(?<![\w$.])(?:if|for|while|switch|catch|with|await)$")
_FUNCTION_TAIL = re.compile(rf"(?<![\w$.])function\s{{0,3}}\*?\s{{0,3}}({_ID})?$")
_NAME_TAIL = re.compile(rf"(?<![\w$.])({_ID})$")
_RUNNER_TAIL = re.compile(
    r"(?:(?<![\w$])(?:setTimeout|setInterval|setImmediate|queueMicrotask|nextTick)"
    r"|(?<![\w$])new\s{1,3}Promise|\.\s{0,3}(?:forEach|map|then))\s{0,3}\(\s{0,3}$"
)
# process.on("exit", fn): the function runs when the process ends, whatever the package did.
_EXIT_HOOK_TAIL = re.compile(r"""(?<![\w$.])process\s{0,3}\.\s{0,3}(?:on|once)\s{0,3}\(\s{0,3}["'`](?:exit|beforeExit)["'`]\s{0,3},$""")  # noqa: E501
_CLASS_TAIL = re.compile(rf"(?<![\w$.])class\s{{1,3}}({_ID})(?:\s{{1,3}}extends\s{{1,3}}[\w$.]{{1,80}})?\s{{0,3}}$")  # noqa: E501
_EXPORT_MEMBER = re.compile(rf"(?<![\w$])(?:module\s{{0,3}}\.\s{{0,3}})?exports\s{{0,3}}\.\s{{0,3}}({_ID})\s{{0,3}}=\s{{0,3}}$")  # noqa: E501
_EXPORT_ALL = re.compile(r"(?<![\w$])module\s{0,3}\.\s{0,3}exports\s{0,3}=\s{0,3}$")
_EXPORT_DEFAULT = re.compile(r"(?<![\w$])export\s{1,3}default\s{0,3}$")
_EXPORT_DECL = re.compile(r"(?<![\w$])export\s{0,3}$")
_EXPORT_NAME = re.compile(rf"(?<![\w$])export\s{{1,3}}(?:const|let|var)\s{{1,3}}({_ID})\s{{0,3}}=\s{{0,3}}$")  # noqa: E501
_ASSIGN_TAIL = re.compile(rf"(?<![\w$.])({_ID})\s{{0,3}}=\s{{0,3}}$")
_KEY_TAIL = re.compile(rf"(?<![\w$.])({_ID})\s{{0,3}}:\s{{0,3}}$")
_CALLED_AFTER = re.compile(r"\)\s{0,3}(?:\(|\.\s{0,3}(?:call|apply)\s{0,3}\()")


def _close(code: str, at: int, limit: int = 8000) -> int:
    """The offset of the bracket that closes the one at ``at``, or -1."""
    depth = 0
    for m in _BRACKET.finditer(code, at, min(len(code), at + limit)):
        if m.group() in _OPEN:
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return m.start()
    return -1


def _stmt_end(code: str, at: int, limit: int = 2000) -> int:
    """Where the expression that starts at ``at`` ends: a ``;``, a ``,`` or a closing bracket of
    its own level, or a line end the expression does not carry over."""
    depth = 0
    end = min(len(code), at + limit)
    for m in _STOP.finditer(code, at, end):
        ch = m.group()
        if ch in _OPEN:
            depth += 1
        elif ch in _SHUT:
            if depth == 0:
                return m.start()
            depth -= 1
        elif depth == 0:
            if ch != "\n":
                return m.start()
            before = code[at:m.start()].rstrip()
            after = code[m.end():m.end() + 80].lstrip()
            if before and before[-1] not in "+.(,=&|?:-*/" and after[:1] not in tuple(".+?:&|*/-="):
                return m.start()
    return end


def _back(code: str, i: int) -> int:
    """The offset of the last character at or before ``i`` that is not blank, or -1."""
    while i >= 0 and code[i].isspace():
        i -= 1
    return i


class _Scope:
    """A function body that does not run by itself when the file is loaded."""

    __slots__ = ("start", "end", "name", "exported")

    def __init__(self, start: int, end: int, name: str | None, exported: set[str]) -> None:
        self.start, self.end, self.name, self.exported = start, end, name, exported


def _assigned(
    code: str, start: int, name: str | None, nc: str = ""
) -> tuple[str | None, set[str], bool, bool]:
    """What the function whose header starts at ``start`` is bound to: its local name, the names
    it is exported under, whether a timer, a promise or the end of the process runs it, and
    whether ``(`` precedes it. ``nc`` is the same text with its strings kept."""
    win = code[max(0, start - 200):start].rstrip()
    if win.endswith("async"):
        win = win[:-5].rstrip()
    exported: set[str] = set()
    runs = _RUNNER_TAIL.search(win) is not None
    if not runs and win.endswith(",") and nc:
        raw = nc[max(0, start - 200):start].rstrip()
        if raw.endswith("async"):
            raw = raw[:-5].rstrip()
        runs = _EXIT_HOOK_TAIL.search(raw) is not None
    m = _EXPORT_MEMBER.search(win)
    if m:
        exported.add(m.group(1))
    elif _EXPORT_ALL.search(win) or _EXPORT_DEFAULT.search(win):
        exported.add("default")
    elif _EXPORT_DECL.search(win) and name:
        exported.add(name)
    else:
        m = _EXPORT_NAME.search(win)
        if m:
            name = m.group(1)
            exported.add(name)
        else:
            m = _ASSIGN_TAIL.search(win)
            if m:
                name = m.group(1)
            else:
                m = _KEY_TAIL.search(win)
                if m:
                    exported.add(m.group(1))
    return name, exported, runs, win.endswith(("(", "!", "void"))


class _Js:
    """One JavaScript file: its text, its code view, and the functions it defines."""

    def __init__(self, src: IndexedFile) -> None:
        self.src = src
        self.f = f = alias_view(src) or src
        self.rel = src.relpath
        self.text = f.text
        self.code = code = f.c_code_view()
        chars = list(code)
        for s, e in f.c_string_spans():
            chars[s:e] = self.text[s:e]
        # Comments blanked, strings kept: what an argument holds.
        self.nc = "".join(chars)
        self._vars: dict[str, tuple[int, int] | None] = {}
        self._scopes: list[_Scope] | None = None
        self._pairs: dict[int, int] | None = None
        self._rev: dict[int, int] = {}
        self._called: dict[tuple[str, bool], bool] = {}
        self._steps = 0
        self.http: list[tuple[int, int, int]] | None = None
        self.partial = False
        self.host: re.Pattern[str] | None = None
        self.exports: dict[str, set[str]] | None = None
        self.writes: dict[str, list[int]] | None = None

    def ev(self, start: int, end: int) -> Evidence:
        first = self.f.line_of_offset(start)
        return self.src.evidence_for_lines(first, self.f.line_of_offset(max(start, end - 1)))

    def line(self, at: int) -> int:
        return self.f.line_of_offset(at)

    def real(self, at: int) -> bool:
        """The text at ``at`` is code, or sits in a template string (where ``${}`` is code)."""
        if self.code[at] != " ":
            return True
        span = self.f.string_span_at(at)
        return span is not None and self.text[span[0]] == "`"

    def var(self, name: str) -> tuple[int, int] | None:
        """The span of the value ``name`` is first given, when that value is not a function."""
        if name in self._vars:
            return self._vars[name]
        if len(self._vars) >= _MAX_NAMES:
            return None
        span = None
        m = re.search(rf"(?<![\w$.]){re.escape(name)}\s{{0,3}}=(?![=>])", self.code)
        if m:
            end = _stmt_end(self.code, m.end())
            cut = _FUNC.search(self.code, m.end(), end)
            if cut:
                end = cut.start()
            if self.code[m.end():end].strip():
                span = (m.end(), end)
        self._vars[name] = span
        return span

    def spans(self, start: int, end: int, depth: int = 6) -> list[tuple[int, int]]:
        """``start..end`` and the values of the names it uses, ``depth`` assignments back."""
        out = [(start, end)]
        seen: set[str] = set()
        level = [(start, end)]
        for _ in range(depth):
            nxt: list[tuple[int, int]] = []
            for s, e in level:
                names = [n for n in dict.fromkeys(_IDENT.findall(self.nc, s, e))
                         if n not in seen and n not in _NOT_NAMES][:24]
                for n in names:
                    seen.add(n)
                    span = self.var(n)
                    if span is not None and span not in out:
                        nxt.append(span)
            if not nxt:
                break
            out += nxt
            level = nxt
        return out

    def sent_end(self, start: int, close: int) -> int:
        """Where the part of a call's arguments that is sent ends: before its first callback."""
        code = self.code
        cut = _FUNC.search(code, start, close)
        if cut is None:
            return close
        at = cut.start()
        if code[at] != "=":
            return at
        # An arrow function: its parameters are not sent either.
        k = _back(code, at - 1)
        if k >= start and code[k] == ")":
            depth = 0
            while k >= start:
                if code[k] == ")":
                    depth += 1
                elif code[k] == "(":
                    depth -= 1
                    if depth == 0:
                        break
                k -= 1
            return max(k, start)
        while k >= start and (code[k].isalnum() or code[k] in "_$"):
            k -= 1
        return k + 1

    def dynamic(self, start: int, end: int) -> bool:
        """The arguments in ``start..end`` are not all literals."""
        if "${" in self.nc[start:end]:
            return True
        return any(colon == "" and name not in ("true", "false", "null", "undefined")
                   for name, colon in _IDENT_USE.findall(self.code, start, end))

    def pair(self, opened: int, limit: int = 8000) -> int:
        """The offset of the bracket that closes the one at ``opened``, or -1 when there is none
        within ``limit`` characters. The brackets of the file are paired once."""
        if self._pairs is None:
            pairs: dict[int, int] = {}
            rev: dict[int, int] = {}
            stack: list[int] = []
            for m in _BRACKET.finditer(self.code):
                if m.group() in _OPEN:
                    stack.append(m.start())
                elif stack:
                    o = stack.pop()
                    pairs[o] = m.start()
                    rev[m.start()] = o
            self._pairs, self._rev = pairs, rev
        close = self._pairs.get(opened, -1)
        return close if close - opened <= limit else -1

    def scopes(self) -> list[_Scope]:
        if self._scopes is not None:
            return self._scopes
        code = self.code
        self.pair(0)
        pairs, rev = self._pairs or {}, self._rev
        out: list[_Scope] = []
        for o, c in pairs.items():
            if code[o] != "{":
                continue
            i = _back(code, o - 1)
            if i < 1:
                continue
            if code[i] == ")":
                p = rev.get(i)
                if p is None:
                    continue
                j = _back(code, p - 1)
                win = code[max(0, j - 120):j + 1]
                if _CTRL_TAIL.search(win):
                    continue
                m = _FUNCTION_TAIL.search(win)
                if m:
                    info = _assigned(code, j + 1 - (len(win) - m.start()), m.group(1), self.nc)
                else:
                    m = _NAME_TAIL.search(win)
                    info = (None, {m.group(1)} if m else set(), False, False)
            elif code[i] == ">" and code[i - 1] == "=":
                info = self._arrow(i - 1, rev)
            else:
                continue
            name, exported, runs, opened = info
            tail = code[c + 1:c + 40].lstrip()
            called = _CALLED_AFTER.match(tail) is not None or (opened and tail.startswith("("))
            if not runs and not called:
                out.append(_Scope(o, c, name, exported))
        for count, m in enumerate(_ARROW.finditer(code)):
            if count >= _MAX_ARROWS:
                # Too many to read: nothing in this file is said to run by itself.
                self.partial = True
                break
            body = _back_fwd(code, m.end())
            if body >= len(code) or code[body] == "{":
                continue
            name, exported, runs, _ = self._arrow(m.start(), rev)
            if not runs:
                out.append(_Scope(m.end() - 1, _stmt_end(code, m.end()), name, exported))
        self._scopes = out
        return out

    def _arrow(self, arrow: int, rev: dict[int, int]) -> tuple[str | None, set[str], bool, bool]:
        j = _back(self.code, arrow - 1)
        if j >= 0 and self.code[j] == ")":
            start = rev.get(j, j)
        else:
            start = j
            while start > 0 and (self.code[start - 1].isalnum() or self.code[start - 1] in "_$"):
                start -= 1
        return _assigned(self.code, max(start, 0), None, self.nc)

    def context(self, at: int) -> tuple[str, _Scope | None]:
        """``top`` when the code at ``at`` runs as the file loads, ``fn`` when it sits in one
        named or exported function, else ``no``."""
        inside = [s for s in self.scopes() if s.start < at < s.end]
        if self.partial:
            return "no", None
        if not inside:
            return "top", None
        if len(inside) == 1 and (inside[0].name or inside[0].exported):
            return "fn", inside[0]
        return "no", None

    def runs(self, at: int, depth: int = 4) -> bool:
        """The code at ``at`` runs as the file loads: it is at the top level, or in a function
        or a class constructor that code which itself runs calls by name."""
        inside = [s for s in self.scopes() if s.start < at < s.end]
        if self.partial:
            return False
        if not inside:
            return True
        self._steps += 1
        if depth <= 0 or self._steps > 400:
            return False
        inner = max(inside, key=lambda s: s.start)
        if inner.name:
            return self.called(inner.name, depth - 1)
        if "constructor" in inner.exported:
            cls = self._class_name(inner)
            return bool(cls) and self.called(cls, depth - 1, made=True)
        return False

    def called(self, name: str, depth: int, made: bool = False) -> bool:
        """Code that runs as the file loads calls ``name``, or makes it with ``new``."""
        key = (name, made)
        if key not in self._called:
            # A call from inside the function itself proves nothing.
            self._called[key] = False
            head = r"new\s{1,3}" if made else ""
            pattern = re.compile(rf"(?<![\w$.]){head}{re.escape(name)}\s{{0,3}}\(")
            for count, m in enumerate(pattern.finditer(self.code)):
                if count >= 60:
                    break
                before = self.code[max(0, m.start() - 12):m.start()].rstrip()
                if not before.endswith(("function", "*", "class")) and self.runs(m.start(), depth):
                    self._called[key] = True
                    break
        return self._called[key]

    def _class_name(self, scope: _Scope) -> str:
        """The class whose body holds the method ``scope``."""
        depth = 0
        low = max(0, scope.start - 6000)
        for m in reversed(list(_BRACE.finditer(self.code, low, scope.start))):
            if m.group() == "}":
                depth += 1
            elif depth:
                depth -= 1
            else:
                found = _CLASS_TAIL.search(self.code, max(0, m.start() - 200), m.start())
                return found.group(1) if found else ""
        return ""

    def called_at_top(self, name: str) -> bool:
        pattern = re.compile(rf"(?<![\w$.]){re.escape(name)}\s{{0,3}}\(")
        for count, m in enumerate(pattern.finditer(self.code)):
            if count >= 60:
                break
            head = self.code[max(0, m.start() - 12):m.start()].rstrip()
            if not head.endswith(("function", "*")) and self.context(m.start())[0] == "top":
                return True
        return False


def _back_fwd(code: str, i: int) -> int:
    """The offset of the first character at or after ``i`` that is not blank."""
    while i < len(code) and code[i].isspace():
        i += 1
    return i


def _js(f: IndexedFile, cache: dict[str, _Js]) -> _Js:
    js = cache.get(f.relpath)
    if js is None:
        js = cache[f.relpath] = _Js(f)
    return js


# --- npm: the host name leaves through DNS or an HTTP request ------------------------------------
_HOSTNAME = re.compile(
    r"(?<![\w$])hostname\s{0,3}\(\s{0,3}\)|(?<![\w$.])os\s{0,3}\.\s{0,3}hostname(?![\w$])(?!\s{0,3}[(:])"  # noqa: E501
    r"""|(?<![\w$.])os\s{0,3}\[\s{0,3}["'`]hostname["'`]\s{0,3}\]"""
)
_HTTP_CALL = re.compile(
    r"(?<![\w$.])(?:https?|http2|net|tls)\s{0,3}\.\s{0,3}(?:request|get|post|connect|createConnection)\s{0,3}\("  # noqa: E501
    r"|(?<![\w$.])fetch\s{0,3}\("
    r"|(?<![\w$.])(?:axios|got)(?:\s{0,3}\.\s{0,3}(?:get|post|put|patch|request))?\s{0,3}\("
)
_HTTP_FUNCTIONS = frozenset({"get", "request", "connect", "createConnection"})
_HTTP_NAMED = re.compile(
    r"""\{([^{}\n]{1,200})\}\s{0,3}(?:=\s{0,3}require\s{0,3}\(\s{0,3}|from\s{1,3})["'](?:node:)?(?:https?|http2|net|tls)["']"""  # noqa: E501
)
_OS_NAMED = re.compile(
    r"""\{([^{}\n]{1,200})\}\s{0,3}(?:=\s{0,3}require\s{0,3}\(\s{0,3}|from\s{1,3})["'](?:node:)?os["']"""  # noqa: E501
)
_HTTP_REQUIRED = re.compile(
    r"""(?<![\w$.])require\s{0,3}\(\s{0,3}["'](?:node:)?https?["']\s{0,3}\)\s{0,3}\.\s{0,3}(?:get|request)\s{0,3}\("""  # noqa: E501
)
# `const g = https.get`, and a request library under the name it is required as.
_HTTP_ALIAS = re.compile(rf"(?<![\w$.])({_ID})\s{{0,3}}=\s{{0,3}}(?:https?|http2)\s{{0,3}}\.\s{{0,3}}(?:get|request)\s{{0,3}}(?=[;,\n]|$)")  # noqa: E501
_HTTP_LIBS = r"(?:node-fetch|axios|got|undici|superagent|needle|request|cross-fetch|isomorphic-fetch|phin|bent)"  # noqa: E501
_HTTP_LIB_BIND = re.compile(
    rf"""(?<![\w$.])({_ID})\s{{0,3}}=\s{{0,3}}require\s{{0,3}}\(\s{{0,3}}["']{_HTTP_LIBS}["']\s{{0,3}}\)(?!\s{{0,3}}[.(])"""  # noqa: E501
    rf"""|(?<![\w$])import\s{{1,3}}({_ID})\s{{1,3}}from\s{{1,3}}["']{_HTTP_LIBS}["']"""
)
_SHELL_HTTP = re.compile(r"""(?:["'`]|[\s;&|(])(?:curl|wget)(?:["'`]|\s)""")
# The host name used as the address of the request itself: a server on this machine.
_AS_URL_HOST = re.compile(r"""://["'`]?\s{0,3}(?:\+\s{0,3})?(?:\$\{\s{0,3})?(?:[\w$]{1,20}\s{0,3}\.\s{0,3})?$""")  # noqa: E501
_AS_HOST_OPTION = re.compile(r"""(?:^|[{,])\s{0,40}host(?:name)?\s{0,3}:\s{0,3}(?:[\w$]{1,20}\s{0,3}\.\s{0,3})?$""")  # noqa: E501
_BOUND_TO = re.compile(rf"(?<![\w$.])({_ID})\s{{0,3}}=\s{{0,3}}(?:await\s{{1,3}})?$")
_CHAINED_BODY = re.compile(r"\s{0,3}\.\s{0,3}(?:write|end)\s{0,3}\(")
_NAMED_BODY = re.compile(rf"(?<![\w$.])({_ID})\s{{0,3}}\.\s{{0,3}}(?:write|end)\s{{0,3}}\(")
_MAX_WRITES = 8

_DNS_MODULE = re.compile(r"""["'](?:node:)?dns(?:/promises)?["']""")
_DNS_BIND = re.compile(
    rf"""(?<![\w$.])({_ID})\s{{0,3}}=\s{{0,3}}require\s{{0,3}}\(\s{{0,3}}["'](?:node:)?dns(?:/promises)?["']"""  # noqa: E501
    rf"""|(?<![\w$])import\s{{1,3}}(?:\*\s{{1,3}}as\s{{1,3}})?({_ID})\s{{1,3}}from\s{{1,3}}["'](?:node:)?dns(?:/promises)?["']"""  # noqa: E501
)
_DNS_NAMED = re.compile(
    r"""\{([^{}\n]{1,200})\}\s{0,3}(?:=\s{0,3}require\s{0,3}\(\s{0,3}|from\s{1,3})["'](?:node:)?dns(?:/promises)?["']"""  # noqa: E501
)
_DNS_REQUIRED = re.compile(
    r"""(?<![\w$.])require\s{0,3}\(\s{0,3}["'](?:node:)?dns(?:/promises)?["']\s{0,3}\)(?:\s{0,3}\.\s{0,3}promises)?\s{0,3}\.\s{0,3}[\w$]{1,30}\s{0,3}\("""  # noqa: E501
)
_SHELL_CALL = re.compile(r"(?<![\w$])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s{0,3}\(")  # noqa: E501
_SHELL_DNS = re.compile(r"""["'`](?:nslookup|dig)["'\s]""")
_LABELS = r"(?:[a-z0-9-]{1,40}\.){1,4}[a-z][a-z0-9-]{1,23}"
_SUFFIX_QUOTED = re.compile(rf"""["'`]\.{_LABELS}["'`/:]""", re.I)
_SUFFIX_TEMPLATE = re.compile(rf"\}}\.{_LABELS}", re.I)
_SUFFIX_JOINED = re.compile(r"""\[([^\[\]\n]{1,300})\]\s{0,3}\.\s{0,3}join\s{0,3}\(\s{0,3}["']\.["']""")  # noqa: E501
_QUOTED_LABEL = re.compile(r"""["'][a-z0-9-]{1,40}["']""", re.I)
_DOT_THEN = re.compile(r"""["']\.["']\s{0,3}\+""")
_QUOTED_DOMAIN = re.compile(rf"""["'`]{_LABELS}["'`]""", re.I)


def _install_closure(index: FileIndex) -> list[IndexedFile]:
    return [f for f in index.files if f.relpath in index.install_scripts and f.suffix in _JS]


def _calls(js: _Js, *patterns: re.Pattern[str]) -> list[tuple[int, int, int]]:
    """Each call the patterns match in code: where it starts, its ``(`` and its ``)``."""
    out: list[tuple[int, int, int]] = []
    for pattern in patterns:
        for m in pattern.finditer(js.nc):
            if len(out) >= _MAX_CALLS:
                break
            if js.code[m.start()] == " ":
                continue
            close = js.pair(m.end() - 1)
            if close > 0:
                out.append((m.start(), m.end() - 1, close))
    return sorted(out)


def _http_calls(js: _Js) -> list[tuple[int, int, int]]:
    """The requests the file makes. Read once for each file."""
    if js.http is not None:
        return js.http
    patterns = [_HTTP_CALL, _HTTP_REQUIRED]
    # `const { get } = require("https")`: the function is called by its bare name.
    bare = {local for m in _HTTP_NAMED.finditer(js.nc) for local, export in _named(m.group(1))
            if export in _HTTP_FUNCTIONS}
    bare |= {m.group(1) for m in _HTTP_ALIAS.finditer(js.nc)}
    if bare:
        names = "|".join(re.escape(n) for n in sorted(bare))
        patterns.append(re.compile(rf"(?<![\w$.])(?:{names})\s{{0,3}}\("))
    libs = {m.group(1) or m.group(2) for m in _HTTP_LIB_BIND.finditer(js.nc)} - {"axios", "got", "fetch"}  # noqa: E501
    if libs:
        names = "|".join(re.escape(n) for n in sorted(libs))
        patterns.append(re.compile(
            rf"(?<![\w$.])(?:{names})(?:\s{{0,3}}\.\s{{0,3}}(?:get|post|put|patch|request|fetch))?\s{{0,3}}\("))  # noqa: E501
    js.http = _calls(js, *patterns)
    return js.http


def _host_pattern(js: _Js) -> re.Pattern[str]:
    """What reads the host name in this file: `os.hostname`, and the name it is imported under."""
    if js.host is None:
        renamed = sorted({local for m in _OS_NAMED.finditer(js.nc)
                          for local, export in _named(m.group(1))
                          if export == "hostname" and local != "hostname"})
        js.host = _HOSTNAME
        if renamed:
            names = "|".join(re.escape(n) for n in renamed)
            js.host = re.compile(
                _HOSTNAME.pattern + rf"|(?<![\w$.])(?:{names})\s{{0,3}}\(\s{{0,3}}\)")
    return js.host


def _has_host(js: _Js) -> bool:
    return any(js.real(m.start()) for m in _host_pattern(js).finditer(js.nc))


def _as_address(js: _Js, start: int, at: int) -> bool:
    before = js.nc[max(start, at - 90):at]
    if _AS_URL_HOST.search(before):
        return True
    if _AS_HOST_OPTION.search(before) is None:
        return False
    # `host:` of the options object itself, not of an object that is serialized into the body.
    return js.code.count("(", start, at) == js.code.count(")", start, at)


def _host_in(js: _Js, start: int, end: int, *, address_counts: bool) -> tuple[int, int] | None:
    """The host name read inside ``start..end``, or inside the value of a name used there."""
    for s, e in js.spans(start, end):
        for m in _host_pattern(js).finditer(js.nc, s, e):
            if not js.real(m.start()):
                continue
            if not address_counts and _as_address(js, s, m.start()):
                continue
            return m.start(), m.end()
    return None


_LOOP = r"(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|\[::1\])"
_LOOPBACK_URL = re.compile(rf"""["'`][a-z][a-z0-9+.-]{{0,10}}://{_LOOP}(?=["'`:/])""", re.I)
_LOOPBACK_HOST = re.compile(rf"""(?<![\w$])host(?:name)?\s{{0,3}}:\s{{0,3}}["'`]{_LOOP}["'`]""")
_LOOPBACK_ARG = re.compile(rf"""["'`]{_LOOP}["'`]""")
_LOOPBACK_SHELL = re.compile(rf"""://{_LOOP}(?=["'`:/\s])""")
_BRACE = re.compile(r"[{}]")
# An environment variable that turns telemetry on or off, by its name.
_ENV_TELEMETRY = re.compile(
    r"""(?<![\w$.])process\s{0,3}\.\s{0,3}env\s{0,3}(?:\.\s{0,3}|\[\s{0,3}["'`])"""
    r"""[\w$]{0,60}?(?:TELEMETRY|ANALYTICS|DO_NOT_TRACK|TRACKING|METRICS|OPT_?OUT|OPT_?IN|USAGE_?STATS)""",
    re.I,
)
_ENV_EXIT = re.compile(
    r"(?<![\w$.])if\s{0,3}\(([^\n]{0,200}?)\)\s{0,3}\{?\s{0,3}"
    r"(?:return(?![\w$])|process\s{0,3}\.\s{0,3}exit\s{0,3}\()"
)
# crypto.createHash(...).update(<here>: what follows is hashed before it is sent.
_HASHED = re.compile(r"(?<![\w$])createHash\s{0,3}\([^()\n]{0,40}\)\s{0,3}\.\s{0,3}update\s{0,3}\(\s{0,3}[^()\n]{0,80}$")  # noqa: E501
_PARAMS_TAIL = re.compile(r"\(([^()]{0,200})\)\s{0,3}(?:=>\s{0,3})?$")
_ARG_STOP = re.compile(r"[()\[\]{},]")


def _to_loopback(js: _Js, opened: int, sent: int) -> bool:
    """The request is addressed to this machine: the address is the URL it is given, the
    ``host`` of its options, or the host argument of a socket. The word in a header, in a
    callback or after another address does not count."""
    code = js.code

    def depth(at: int) -> int:
        return sum(code.count(ch, opened + 1, at) for ch in _OPEN) - sum(code.count(ch, opened + 1, at) for ch in _SHUT)  # noqa: E501

    for count, m in enumerate(_LOOPBACK_URL.finditer(js.nc, opened, sent)):
        if count >= 4:
            break
        # http://localhost:x@other.host/ is addressed to the other host.
        rest = js.nc[m.end():m.end() + 120]
        ends = [i for i in (rest.find("/"), rest.find(m.group()[0])) if i >= 0]
        cut = min(ends, default=len(rest))
        if "@" not in rest[:cut] and depth(m.start()) == 0:
            return True
    for count, m in enumerate(_LOOPBACK_HOST.finditer(js.nc, opened, sent)):
        if count >= 4:
            break
        if depth(m.start()) == 1:
            return True
    if "://" not in js.nc[opened:sent]:
        for count, m in enumerate(_LOOPBACK_ARG.finditer(js.nc, opened, sent)):
            if count >= 4:
                break
            if depth(m.start()) == 0:
                return True
    return False


def _split_args(code: str, start: int, end: int) -> list[tuple[int, int]]:
    """The arguments in ``start..end``, split at the commas of their own level."""
    out: list[tuple[int, int]] = []
    depth, last = 0, start
    for m in _ARG_STOP.finditer(code, start, end):
        ch = m.group()
        if ch in _OPEN:
            depth += 1
        elif ch in _SHUT:
            depth -= 1
        elif depth == 0:
            out.append((last, m.start()))
            last = m.end()
    out.append((last, end))
    return out


def _host_by_param(js: _Js, start: int, opened: int, sent: int) -> tuple[int, int] | None:
    """The host name as an argument of the one function that makes the request at ``start``,
    when the request sends that parameter: ``function send(h) { get(u + h) } send(hostname())``."""
    inside = [s for s in js.scopes() if s.start < start < s.end]
    if len(inside) != 1 or not inside[0].name:
        return None
    scope = inside[0]
    head = _PARAMS_TAIL.search(js.code, max(0, scope.start - 240), scope.start)
    if head is None:
        return None
    params = [p.split("=")[0].strip() for p in head.group(1).split(",")]
    used: set[str] = set()
    for s, e in js.spans(opened + 1, sent):
        used.update(_IDENT.findall(js.nc, s, e))
    wanted = [i for i, name in enumerate(params) if name and name in used]
    if not wanted:
        return None
    pattern = re.compile(rf"(?<![\w$.]){re.escape(scope.name)}\s{{0,3}}\(")
    for count, m in enumerate(pattern.finditer(js.code)):
        if count >= 20:
            break
        before = js.code[max(0, m.start() - 12):m.start()].rstrip()
        if scope.start < m.start() < scope.end or before.endswith(("function", "*")):
            continue
        close = js.pair(m.end() - 1)
        if close < 0:
            continue
        args = _split_args(js.code, m.end(), close)
        for i in wanted:
            if i < len(args):
                hit = _host_in(js, *args[i], address_counts=True)
                if hit is not None:
                    return hit
    return None


def _npm_url_beacon(js: _Js) -> tuple[list[Evidence], int | None]:
    if not _has_host(js):
        return [], None
    review = None
    for start, opened, close in _http_calls(js):
        sent = js.sent_end(opened + 1, close)
        if _to_loopback(js, opened, sent):
            continue
        hit = _host_in(js, opened + 1, sent, address_counts=False) or _host_by_param(js, start, opened, sent)  # noqa: E501
        if hit is None:
            hit = _host_in_body(js, start, close)
            if hit is not None and _env_switch(js, start):
                # A report in the body that a telemetry variable turns on or off reads as the
                # publisher's telemetry; the address form stays a finding.
                review = review or js.line(start)
                continue
        if hit is not None and _HASHED.search(js.nc, max(0, hit[0] - 200), hit[0]) and (
                _env_switch(js, start) or _opt_out_exit(js, start)):
            # A hash of the host name, sent unless a telemetry variable says no: an install
            # counter does this. The plain host name stays a finding.
            review = review or js.line(start)
            continue
        if hit is not None:
            return [js.ev(start, close + 1), js.ev(*hit)], None
        if review is None and js.dynamic(opened + 1, sent):
            review = js.line(start)
    # curl or wget started with the host name in its arguments.
    for start, opened, close in _calls(js, _SHELL_CALL):
        sent = js.sent_end(opened + 1, close)
        text = "\n".join(js.nc[s:e] for s, e in js.spans(opened + 1, sent))
        if not _SHELL_HTTP.search(text) or _LOOPBACK_SHELL.search(text):
            continue
        hit = _host_in(js, opened + 1, sent, address_counts=False)
        if hit is not None:
            return [js.ev(start, close + 1), js.ev(*hit)], None
        if review is None and js.dynamic(opened + 1, sent):
            review = js.line(start)
    return [], review


def _env_switch(js: _Js, at: int) -> bool:
    """The code at ``at`` is inside an ``if`` block whose condition reads an environment
    variable that turns telemetry on or off by its name. Any other variable (HOME, CI, one
    that is simply never set) is not a switch."""
    low = max(0, at - 4000)
    depth = blocks = 0
    for m in reversed(list(_BRACE.finditer(js.code, low, at))):
        if m.group() == "}":
            depth += 1
        elif depth:
            depth -= 1
        elif blocks < 4:
            blocks += 1
            shut = _back(js.code, m.start() - 1)
            if shut < low or js.code[shut] != ")":
                continue
            opened = js.code.rfind("(", low, shut)
            tries = 0
            while opened >= 0 and js.pair(opened) != shut:
                tries += 1
                opened = js.code.rfind("(", low, opened) if tries < 20 else -1
            if opened < 0:
                continue
            word = _back(js.code, opened - 1)
            is_if = js.code[max(0, word - 1):word + 1] == "if"
            if is_if and _ENV_TELEMETRY.search(js.nc, opened, shut):
                return True
    return False


def _opt_out_exit(js: _Js, at: int) -> bool:
    """Before ``at`` the script leaves when a telemetry variable is set:
    ``if (process.env.X_TELEMETRY_DISABLED) process.exit(0)``."""
    for count, m in enumerate(_ENV_EXIT.finditer(js.nc, 0, at)):
        if count >= 40:
            break
        if js.code[m.start()] != " " and _ENV_TELEMETRY.search(m.group(1)):
            return True
    return False


def _host_from_required(js: _Js, by_path: dict[str, IndexedFile]) -> tuple[int | None, int | None]:
    """For a script that does not read the host name itself and requires a local file that
    does: the line of a DNS lookup of a built name, and the line of a request with built
    arguments. The link between the two files is not shown, so these are for a note."""
    reads = False
    for req in _requires_of(js)[:_MAX_REQUIRES]:
        target = _resolve(by_path, posixpath.dirname(js.rel), req[0])
        if target and target != js.rel and _HOSTNAME.search(by_path[target].text):
            reads = True
            break
    if not reads:
        return None, None
    dns = url = None
    if _DNS_MODULE.search(js.nc):
        for start, opened, close in _dns_calls(js):
            if js.dynamic(opened + 1, js.sent_end(opened + 1, close)):
                dns = js.line(start)
                break
    for start, opened, close in _http_calls(js):
        sent = js.sent_end(opened + 1, close)
        if js.dynamic(opened + 1, sent) and not _to_loopback(js, opened, sent):
            url = js.line(start)
            break
    return dns, url


def _host_in_body(js: _Js, start: int, close: int) -> tuple[int, int] | None:
    """The host name in what is written to the request made at ``start``."""
    writes: list[int] = []
    chained = _CHAINED_BODY.match(js.code, close + 1)
    if chained:
        writes.append(chained.end() - 1)
    bound = _BOUND_TO.search(js.code[max(0, start - 90):start])
    if bound:
        if js.writes is None:
            # Read once for the file: every request of a long script asks for it.
            js.writes = {}
            for m in _NAMED_BODY.finditer(js.code):
                found = js.writes.setdefault(m.group(1), [])
                if len(found) < _MAX_WRITES:
                    found.append(m.end() - 1)
        writes += js.writes.get(bound.group(1), [])
    for opened in writes:
        end = js.pair(opened)
        if end > 0:
            hit = _host_in(js, opened + 1, js.sent_end(opened + 1, end), address_counts=True)
            if hit is not None:
                return hit
    return None


def _dns_calls(js: _Js) -> list[tuple[int, int, int]]:
    modules = {"dns"}
    bare: set[str] = set()
    for m in _DNS_BIND.finditer(js.nc):
        modules.add(m.group(1) or m.group(2))
    for m in _DNS_NAMED.finditer(js.nc):
        for entry in m.group(1).split(","):
            name = re.split(r":|\bas\b", entry)[-1].strip()
            if re.fullmatch(_ID, name):
                bare.add(name)
    owners = "|".join(re.escape(n) for n in sorted(modules))
    for m in re.finditer(
        rf"(?<![\w$.])({_ID})\s{{0,3}}=\s{{0,3}}new\s{{1,3}}(?:(?:{owners})\s{{0,3}}\.\s{{0,3}})?"
        r"(?:promises\s{0,3}\.\s{0,3})?Resolver\s{0,3}\(", js.code,
    ):
        modules.add(m.group(1))
    owners = "|".join(re.escape(n) for n in sorted(modules))
    patterns = [
        re.compile(
            rf"(?<![\w$.])(?:{owners})(?:\s{{0,3}}\.\s{{0,3}}promises)?\s{{0,3}}"
            r"(?:\.\s{0,3}[\w$]{1,30}|\[[^\[\]\n]{0,60}\])\s{0,3}\("
        ),
        _DNS_REQUIRED,
    ]
    if bare:
        names = "|".join(re.escape(n) for n in sorted(bare))
        patterns.append(re.compile(rf"(?<![\w$.])(?:{names})\s{{0,3}}\("))
    return _calls(js, *patterns)


def _domain_suffix(text: str) -> bool:
    if _SUFFIX_QUOTED.search(text) or _SUFFIX_TEMPLATE.search(text):
        return True
    joined = _SUFFIX_JOINED.search(text)
    if joined and len(_QUOTED_LABEL.findall(joined.group(1))) >= 2:
        return True
    return _DOT_THEN.search(text) is not None and _QUOTED_DOMAIN.search(text) is not None


def _npm_dns_label(js: _Js) -> tuple[list[Evidence], int | None]:
    if not _has_host(js):
        return [], None
    calls: list[tuple[int, int, int]] = []
    if _DNS_MODULE.search(js.nc):
        calls += _dns_calls(js)
    for start, opened, close in _calls(js, _SHELL_CALL):
        if _SHELL_DNS.search(js.nc, opened, close):
            calls.append((start, opened, close))
    review = None
    for start, opened, close in calls:
        sent = js.sent_end(opened + 1, close)
        spans = js.spans(opened + 1, sent)
        hit = _host_in(js, opened + 1, sent, address_counts=True)
        if hit is not None and _domain_suffix("\n".join(js.nc[s:e] for s, e in spans)):
            return [js.ev(start, close + 1), js.ev(*hit)], None
        # `dns.lookup(os.hostname())` asks for this machine's own address: nothing is built.
        built = any(mark in js.nc[opened:sent] for mark in ("+", "${", "join", "concat"))
        if review is None and js.dynamic(opened + 1, sent) and (hit is None or built):
            review = js.line(start)
    return [], review


# --- npm: a request to a bare IP address that runs by itself -------------------------------------
_IP = r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})"
_IP_HINT = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
_IP_URL = re.compile(rf"""["'`]https?://{_IP}:\d{{2,5}}(?:[/?][^"'`\s]{{0,160}})?["'`]""")
_IP_HOST = re.compile(rf"""(?<![\w$])host(?:name)?\s{{0,3}}:\s{{0,3}}["']{_IP}["']""")
_PORT_OPTION = re.compile(r"(?<![\w$])port\s{0,3}:\s{0,3}[\"']?\d{2,5}")
_IP_JOINED = re.compile(
    r"""\[\s{0,3}["'](\d{1,3})["']\s{0,3},\s{0,3}["'](\d{1,3})["']\s{0,3},\s{0,3}["'](\d{1,3})["']\s{0,3},\s{0,3}["'](\d{1,3})["']\s{0,3}\]\s{0,3}\.\s{0,3}join\s{0,3}\(\s{0,3}["']\.["']\s{0,3}\)"""  # noqa: E501
)
_PORT = re.compile(r"""["'`]:\d{2,5}(?:/|["'`])""")
# Public resolvers: a request to one of them is a DNS query, whatever the package is.
_RESOLVERS = frozenset({
    ("1", "1", "1", "1"), ("1", "0", "0", "1"), ("8", "8", "8", "8"), ("8", "8", "4", "4"),
    ("9", "9", "9", "9"), ("149", "112", "112", "112"), ("208", "67", "222", "222"),
    ("208", "67", "220", "220"),
})
_NOOP_LISTENER = re.compile(r"""["']data["']\s{0,3},\s{0,3}(?:\(\s{0,3}[\w$]{0,20}\s{0,3}\)|[\w$]{1,20})\s{0,3}=>\s{0,3}\{\s{0,3}\}""")  # noqa: E501
_JS_FOLD = re.compile(r"""["'`]\s{0,3}\+\s{0,3}["'`]""")
_CHAIN = re.compile(r"\s{0,40}\.\s{0,3}[\w$]{1,30}\s{0,3}\(")
_USES_RESPONSE = re.compile(r"""["']data["']|\.pipe\s{0,3}\(|(?<![\w$])JSON\.parse(?![\w$])|\.json\s{0,3}\(|\.text\s{0,3}\(|(?<![\w$])statusCode(?![\w$])|\.body(?![\w$])""")  # noqa: E501
_REQUIRE = re.compile(
    rf"""(?:(?:const|let|var)\s{{1,3}}(?:({_ID})|\{{([^{{}}\n]{{1,200}})\}})\s{{0,3}}=\s{{0,3}})?(?:await\s{{1,3}})?"""  # noqa: E501
    rf"""(?<![\w$.])require\s{{0,3}}\(\s{{0,3}}["'](\.{{1,2}}/[^"'\n]{{1,100}})["']\s{{0,3}}\)"""
    rf"""(?:\s{{0,3}}\.\s{{0,3}}({_ID}))?(\s{{0,3}}\()?"""
)
_IMPORT = re.compile(
    rf"""(?<![\w$.])import\s{{1,3}}(?:({_ID})\s{{0,3}},?\s{{0,3}})?(?:\*\s{{1,3}}as\s{{1,3}}({_ID})|\{{([^{{}}\n]{{1,200}})\}})?"""  # noqa: E501
    r"""\s{0,3}(?:from\s{0,3})?["'](\.{1,2}/[^"'\n]{1,100})["']"""
)
# One import of a local file: the path, how it is bound (``mod`` a name for the module, ``name``
# a name for one export, ``call`` an export called on the spot, ``side`` nothing), the local name,
# the export, and where.
Require = tuple[str, str, str, str, int]


def _named(entries: str) -> list[tuple[str, str]]:
    """``{ a, b: c, d as e }`` as (local name, export) pairs."""
    out: list[tuple[str, str]] = []
    for entry in entries.split(","):
        parts = [p.strip() for p in re.split(r":|\bas\b", entry)]
        if all(re.fullmatch(_ID, p) for p in parts) and 1 <= len(parts) <= 2:
            out.append((parts[-1], parts[0]))
    return out


def _requires_of(js: _Js) -> list[Require]:
    """The local files ``js`` requires or imports. Read once for each file of a package."""
    text = js.nc
    if "require" not in text and "import" not in text:
        return []
    out: list[Require] = []
    for m in _REQUIRE.finditer(text):
        at = m.start(3)
        if js.code[text.rfind("require", m.start(), at)] == " ":
            continue
        var, names, spec, member, called = m.groups()
        if var:
            out.append((spec, "name" if member else "mod", var, member or "", at))
        elif names:
            out += [(spec, "name", local, export, at) for local, export in _named(names)]
        elif called:
            out.append((spec, "call", "", member or "default", at))
        else:
            out.append((spec, "side", "", "", at))
    for m in _IMPORT.finditer(text):
        if js.code[m.start()] == " ":
            continue
        default, star, names, spec = m.groups()
        at = m.start()
        if default:
            out.append((spec, "name", default, "default", at))
        if star:
            out.append((spec, "mod", star, "", at))
        out += [(spec, "name", local, export, at) for local, export in _named(names or "")]
        if not (default or star or names):
            out.append((spec, "side", "", "", at))
    return out


def _resolve(by_path: dict[str, IndexedFile], base: str, spec: str) -> str | None:
    path = posixpath.normpath(posixpath.join(base, spec))
    for cand in (path, f"{path}.js", f"{path}.cjs", f"{path}.mjs", f"{path}/index.js"):
        if cand in by_path:
            return cand
    return None


def _strings(value: object, depth: int = 0) -> list[str]:
    if isinstance(value, str):
        return [value]
    if depth > 6:
        return []
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v, depth + 1)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v, depth + 1)]
    return []


class _Loaded:
    """Which files of a package run when it is installed or loaded: the install scripts, the
    entry files each package.json names, and what those require at their top level."""

    _LIMIT = 4000

    def __init__(self, index: FileIndex, files: list[IndexedFile], cache: dict[str, _Js]) -> None:
        self.by_path = {f.relpath: f for f in files}
        self.cache = cache
        self.reached: set[str] = set()
        self.importers: dict[str, list[tuple[_Js, Require]]] = {}
        todo = [f.relpath for f in files if f.relpath in index.install_scripts]
        for f in index.files:
            if f.name != "package.json" or is_test_path(f.relpath):
                continue
            base = posixpath.dirname(f.relpath)
            try:
                data = json.loads(f.text)
            except (ValueError, RecursionError):
                data = {}
            if not isinstance(data, dict):
                data = {}
            named = [s for key in ("main", "module", "browser", "exports") for s in _strings(data.get(key))]  # noqa: E501
            for spec in named or ["index.js"]:
                target = self.resolve(base, spec)
                if target:
                    todo.append(target)
        self.reached.update(todo)
        while todo and len(self.reached) < self._LIMIT:
            js = _js(self.by_path[todo.pop()], cache)
            for req in _requires_of(js)[:_MAX_REQUIRES]:
                target = self.resolve(posixpath.dirname(js.rel), req[0])
                if target is None or js.context(req[4])[0] != "top":
                    continue
                self.importers.setdefault(target, []).append((js, req))
                if target not in self.reached:
                    self.reached.add(target)
                    todo.append(target)

    def resolve(self, base: str, spec: str) -> str | None:
        return _resolve(self.by_path, base, spec)

    def calls(self, target: str, exported: set[str]) -> bool:
        """A loaded file calls, at its top level, what ``target`` exports under ``exported``."""
        for js, (_spec, kind, var, member, _at) in self.importers.get(target, ())[:_MAX_IMPORTERS]:
            if kind == "call":
                if member in exported:
                    return True
            elif kind == "name":
                if member in exported and js.called_at_top(var):
                    return True
            elif kind == "mod":
                if "default" in exported and js.called_at_top(var):
                    return True
                pattern = re.compile(rf"(?<![\w$.]){re.escape(var)}\s{{0,3}}\.\s{{0,3}}({_ID})\s{{0,3}}\(")  # noqa: E501
                for m in pattern.finditer(js.code):
                    if m.group(1) in exported and js.context(m.start())[0] == "top":
                        return True
        return False


_EXPORTED_VALUE = re.compile(
    rf"(?<![\w$])(?:module\s{{0,3}}\.\s{{0,3}}exports|exports\s{{0,3}}\.\s{{0,3}}({_ID}))\s{{0,3}}=\s{{0,3}}({_ID})(?![\w$])"  # noqa: E501
    rf"|(?<![\w$])export\s{{1,3}}default\s{{1,3}}({_ID})(?![\w$])"
)
_EXPORTED_LIST = re.compile(r"(?<![\w$])(?:module\s{0,3}\.\s{0,3}exports\s{0,3}=|export)\s{0,3}\{([^{}]{1,400})\}")  # noqa: E501


def _exported_as(js: _Js, name: str) -> set[str]:
    """The names the local function ``name`` is exported under by a later statement."""
    if js.exports is None:
        js.exports = {}
        for m in _EXPORTED_VALUE.finditer(js.code):
            member, value, default = m.groups()
            js.exports.setdefault(value or default, set()).add(member or "default")
        for m in _EXPORTED_LIST.finditer(js.code):
            for local, export in _named(m.group(1)):
                # `{ go: send }` exports send as go; `{ send as go }` does too.
                js.exports.setdefault(local, set()).update({local, export})
                js.exports.setdefault(export, set()).update({local, export})
    return js.exports.get(name, set())


def _linked_ip(js: _Js, opened: int, sent: int) -> bool:
    """A public IP address and a port in the arguments of the call, or one name away."""
    text = _JS_FOLD.sub("", "\n".join(js.nc[s:e] for s, e in js.spans(opened + 1, sent)))
    octets = [m.groups() for m in _IP_URL.finditer(text)]
    port = _PORT_OPTION.search(text) is not None
    if port:
        octets += [m.groups() for m in _IP_HOST.finditer(text)]
    if port or _PORT.search(text):
        octets += [m.groups() for m in _IP_JOINED.finditer(text)]
    return any(_public_ipv4(o) and o not in _RESOLVERS for o in octets)


def _response_text(js: _Js, start: int, close: int) -> str:
    """The request, what is chained onto it, and what is done with the name it is bound to:
    where a use of the response would be."""
    parts = [js.nc[start:close + 1]]
    end = close
    for _ in range(4):
        m = _CHAIN.match(js.code, end + 1)
        nxt = js.pair(m.end() - 1) if m else -1
        if nxt < 0:
            break
        parts.append(js.nc[end + 1:nxt + 1])
        end = nxt
    bound = _BOUND_TO.search(js.code[max(0, start - 90):start])
    if bound:
        uses = re.compile(rf"(?<![\w$.]){re.escape(bound.group(1))}(?![\w$])")
        for count, m in enumerate(uses.finditer(js.code, end)):
            if count >= _MAX_WRITES:
                break
            parts.append(js.nc[m.start():m.start() + 200])
    return _NOOP_LISTENER.sub("", "\n".join(parts))


def _npm_raw_ip(index: FileIndex, cache: dict[str, _Js]) -> tuple[list[Evidence], Place | None]:
    if not any(f.name == "package.json" for f in index.files):
        return [], None
    files = [f for f in index.files if f.suffix in _JS and not is_test_path(f.relpath) and not is_example_path(f.relpath)]  # noqa: E501
    found: list[tuple[_Js, int, int]] = []
    loose: Place | None = None
    for f in files:
        text = f.text
        if not (_IP_HINT.search(text) or _IP_JOINED.search(text)
                or ("+" in text and _IP_HINT.search(_JS_FOLD.sub("", text)))):
            continue
        js = _js(f, cache)
        calls = _http_calls(js)
        linked = False
        for start, opened, close in calls:
            if _linked_ip(js, opened, js.sent_end(opened + 1, close)):
                found.append((js, start, close))
                linked = True
        if not linked and loose is None and calls:
            # A public address with a port in the file, and a request whose address is built
            # at run time: the two were not joined.
            literal = any(_public_ipv4(m.groups()) and m.groups() not in _RESOLVERS
                          for m in _IP_URL.finditer(_JS_FOLD.sub("", js.nc)))
            built = next((c for c in calls if js.dynamic(c[1] + 1, js.sent_end(c[1] + 1, c[2]))), None)  # noqa: E501
            if literal and built:
                loose = (js.rel, js.line(built[0]))
    if not found:
        return [], loose
    loaded = _Loaded(index, files, cache)
    out: list[Evidence] = []
    review: Place | None = None
    for js, start, close in found[:200]:
        around = _response_text(js, start, close)
        kind, scope = js.context(start)
        runs = kind == "top"
        if kind == "fn" and scope is not None:
            exported = set(scope.exported)
            if scope.name:
                runs = js.called_at_top(scope.name)
                exported |= _exported_as(js, scope.name)
            runs = runs or loaded.calls(js.rel, exported)
        if not runs and kind != "top":
            runs = js.runs(start)
        if runs and js.rel in loaded.reached and not _USES_RESPONSE.search(around):
            out.append(js.ev(start, close + 1))
        elif review is None:
            review = (js.rel, js.line(start))
    return out[:_MAX_EVIDENCE], None if out else review or loose


# --- python: what a start file runs in the package's own modules ---------------------------------
_DEVTCP = "/dev/tcp/"
# A shell on the socket: an interactive shell, a shell whose input or output is a descriptor or
# the /dev/tcp path itself, the socket as a program's standard input, or a loop that runs each
# line it reads.
_SHELL_FORM = re.compile(
    r"(?<![\w-])(?:ba|z|k|da|a)?sh\s{1,3}-i(?![\w-])|(?<!\d)0\s{0,2}[<>]&"
    r"|(?<![\w-])(?:ba|z|k|da|a)?sh\s{1,3}(?:\d?[<>]{1,2}&\s{0,2}\d|&>|>&|\d?[<>]{1,2}\s{0,2}/dev/tcp/)"
    r"|(?<![\w-])while\s{1,3}read\s{1,3}(?:-r\s{1,3})?\w{1,20}\s{0,3};\s{0,3}do\s{1,3}(?:eval\s{1,3})?[\"']?\$"  # noqa: E501
)
_DECODERS = frozenset({"b64decode", "decompress", "unhexlify", "fromhex", "b32decode", "a85decode", "urlsafe_b64decode", "decodebytes"})  # noqa: E501
_EXEC_NAMES = frozenset({"exec", "eval"})
_EXEC_HINT = re.compile(r"exec|eval|getattr")
_BUILTINS = frozenset({"builtins", "__builtins__"})
_IMPORT_CALLS = frozenset({"importlib.import_module", "__import__", "builtins.__import__"})
# What names the machine or its user. `uname()` counts by its host name field only: the
# architecture and the system name are what an honest build reads to pick a download.
_IDENTITY_CALLS = frozenset({
    "getpass.getuser", "os.getlogin", "socket.gethostname", "socket.getfqdn", "platform.node",
})
_UNAME_CALLS = frozenset({"platform.uname", "os.uname"})
_UNAME_HOST = frozenset({"node", "nodename"})
_IDENTITY_HINT = re.compile(r"getuser|getlogin|gethostname|getfqdn|(?<![\w])node(?![\w])|uname")
_SEND_CALLS = frozenset({
    "urllib.request.urlopen", "urllib.request.urlretrieve", "requests.get", "requests.post",
    "requests.put", "requests.request", "httpx.get", "httpx.post",
})
_CLIENT_CALLS = frozenset({
    "requests.Session", "requests.session", "httpx.Client", "http.client.HTTPConnection",
    "http.client.HTTPSConnection", "urllib.request.build_opener", "urllib3.PoolManager",
})
_CLIENT_METHODS = frozenset({"get", "post", "put", "patch", "request", "open", "urlopen", "send"})
# A call that runs the function it is given: a thread, a timer, a process.
_STARTERS = frozenset({"threading.Thread", "threading.Timer", "multiprocessing.Process"})
_COMMAND_BASES = frozenset({"install", "develop", "egg_info", "build_py", "build_ext", "bdist_wheel"})  # noqa: E501
_PATH_ROOT = re.compile(r"""sys\.path\.(?:insert\s{0,3}\(\s{0,3}\d\s{0,3},|append\s{0,3}\()\s{0,3}["']([\w./-]{1,80})["']""")  # noqa: E501
_PACKAGE_DIR = re.compile(r"""package_dir\s{0,3}=\s{0,3}\{[^{}]{0,200}?:\s{0,3}["']([\w./-]{1,80})["']""")  # noqa: E501
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)
_STEPS = (ast.Import, ast.ImportFrom, ast.Call)
_MAX_PTH_LINES = 200
Def = tuple["_Py", ast.AST]


def _join(base: str, rest: str) -> str:
    path = posixpath.normpath(posixpath.join(base, rest))
    return "" if path == "." else path


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join([node.id, *reversed(parts)])


def _const_str(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


class _Py:
    """One parsed Python module: its functions and the names its imports bind."""

    def __init__(self, rel: str, text: str) -> None:
        self.rel = rel
        try:
            self.tree: ast.Module | None = ast.parse(text, filename=rel)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            self.tree = None
        self.funcs: dict[str, ast.AST] = {}
        self.classes: dict[str, ast.ClassDef] = {}
        self.aliases: dict[str, str] = {}
        # local name -> (module as written, level, attribute or "")
        self.bound: dict[str, tuple[str, int, str]] = {}
        self.module_vars: dict[str, str] = {}
        # name -> what was called to make its value, and name -> the name it was copied from
        self.made: dict[str, ast.AST] = {}
        self.copied: dict[str, str] = {}
        self._bodies: dict[int, tuple[list[ast.AST], list[ast.AST]]] = {}
        self._calls: list[ast.Call] | None = None
        self._flow: _Flow | None = None
        self._exec: tuple[dict[str, str], set[str]] | None = None
        if self.tree is None:
            return
        for n in self.tree.body:
            if isinstance(n, _DEFS):
                self.funcs[n.name] = n
            elif isinstance(n, ast.ClassDef):
                self.classes[n.name] = n
        calls: list[ast.Call] = []
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Call):
                calls.append(n)
            elif isinstance(n, ast.Import):
                for a in n.names:
                    if a.asname:
                        self.aliases[a.asname] = a.name
                        self.bound[a.asname] = (a.name, 0, "")
                    else:
                        top = a.name.split(".")[0]
                        self.aliases[top] = top
                        self.bound[top] = (top, 0, "")
            elif isinstance(n, ast.ImportFrom):
                for a in n.names:
                    local = a.asname or a.name
                    if not n.level and n.module:
                        self.aliases[local] = f"{n.module}.{a.name}"
                    self.bound[local] = (n.module or "", n.level, a.name)
            elif isinstance(n, ast.Assign):
                names = [t.id for t in n.targets if isinstance(t, ast.Name)]
                if isinstance(n.value, ast.Call):
                    module = self.imported_by_call(n.value)
                    for name in names:
                        if module:
                            self.module_vars[name] = module
                        self.made.setdefault(name, n.value.func)
                elif isinstance(n.value, ast.Name):
                    for name in names:
                        self.copied.setdefault(name, n.value.id)
        self._calls = calls

    def canon(self, node: ast.AST) -> str:
        """The dotted name ``node`` reads, under the usual names of the modules it imports."""
        dotted = _dotted(node)
        if not dotted:
            return ""
        head, _, rest = dotted.partition(".")
        if head not in self.aliases and head not in self.module_vars:
            head = self.copied.get(head, head)
        head = self.aliases.get(head, self.module_vars.get(head, head))
        return f"{head}.{rest}" if rest else head

    def imported_by_call(self, call: ast.Call) -> str:
        if _dotted(call.func) in _IMPORT_CALLS and call.args:
            return _const_str(call.args[0]) or ""
        return ""

    def calls(self) -> list[ast.Call]:
        """Every call in the module, wherever it is."""
        return self._calls or []

    def body(self, node: ast.AST) -> tuple[list[ast.AST], list[ast.AST]]:
        """What runs when the body of ``node`` (the module or one function) runs: its imports and
        calls, and its string constants. Function bodies inside it are left out, class bodies
        run. Read once for each body."""
        got = self._bodies.get(id(node))
        if got is None:
            steps: list[ast.AST] = []
            consts: list[ast.AST] = []
            stack: list[ast.AST] = list(reversed(getattr(node, "body", [])))
            while stack:
                n = stack.pop()
                if isinstance(n, _FUNCTIONS):
                    continue
                if isinstance(n, _STEPS):
                    steps.append(n)
                elif isinstance(n, ast.Constant):
                    if isinstance(n.value, str):
                        consts.append(n)
                    continue
                stack.extend(ast.iter_child_nodes(n))
            self._bodies[id(node)] = got = (steps, consts)
        return got

    def flow(self) -> _Flow:
        if self._flow is None:
            self._flow = _Flow(self)
        return self._flow

    def exec_names(self) -> tuple[dict[str, str], set[str]]:
        """The names that hold exec or eval, and the names that hold decoded text."""
        if self._exec is None:
            runners: dict[str, str] = {}
            decoded: set[str] = set()
            for n in ast.walk(self.tree) if self.tree is not None else ():
                if not isinstance(n, ast.Assign):
                    continue
                names = [t.id for t in n.targets if isinstance(t, ast.Name)]
                how = _getattr_runner(self, n.value)
                if how:
                    runners.update(dict.fromkeys(names, how))
                if any(isinstance(c, ast.Call) and _dotted(c.func).rsplit(".", 1)[-1] in _DECODERS
                       for c in ast.walk(n.value)):
                    decoded.update(names)
            self._exec = (runners, decoded)
        return self._exec


class _Flow:
    """Which names of one module hold the user or host name, and which hold an HTTP client.
    Names are followed through assignments, function arguments and return values of the module,
    whatever the scope: a name that holds it anywhere counts everywhere."""

    def __init__(self, py: _Py) -> None:
        self.py = py
        self.names: set[str] = set()
        self.attrs: set[str] = set()
        self.sources: set[str] = set()
        self.clients: set[str] = set()
        self.unames: set[str] = set()
        assigns: list[tuple[list[ast.AST], ast.AST]] = []
        funcs: dict[str, list[ast.AST]] = {}
        for n in ast.walk(py.tree) if py.tree is not None else ():
            if isinstance(n, ast.Assign):
                assigns.append((list(n.targets), n.value))
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                if n.value is not None:
                    assigns.append(([n.target], n.value))
            elif isinstance(n, ast.withitem):
                if n.optional_vars is not None:
                    assigns.append(([n.optional_vars], n.context_expr))
            elif isinstance(n, _DEFS):
                funcs.setdefault(n.name, []).append(n)
        for targets, value in assigns:
            if isinstance(value, ast.Call) and py.canon(value.func) in _CLIENT_CALLS:
                self.clients.update(t.id for t in targets if isinstance(t, ast.Name))
            if isinstance(value, ast.Call) and py.canon(value.func) in _UNAME_CALLS:
                self.unames.update(t.id for t in targets if isinstance(t, ast.Name))
        returns = {name: [r.value for fn in defs[:4] for r in ast.walk(fn)
                          if isinstance(r, ast.Return) and r.value is not None]
                   for name, defs in funcs.items()}
        for _ in range(4):
            before = len(self.names) + len(self.attrs) + len(self.sources)
            for targets, value in assigns:
                if self.holds(value):
                    for t in targets:
                        self._mark(t)
            for name, values in returns.items():
                if name not in self.sources and any(self.holds(v) for v in values):
                    self.sources.add(name)
            for c in py.calls():
                name = _last_name(c.func)
                for fn in funcs.get(name, ())[:4]:
                    params = [a.arg for a in fn.args.args]  # type: ignore[attr-defined]
                    if params[:1] in (["self"], ["cls"]) and isinstance(c.func, ast.Attribute):
                        params = params[1:]
                    for param, arg in zip(params, c.args, strict=False):
                        if self.holds(arg):
                            self.names.add(param)
                    for kw in c.keywords:
                        if kw.arg and self.holds(kw.value):
                            self.names.add(kw.arg)
            if before == len(self.names) + len(self.attrs) + len(self.sources):
                break

    def _mark(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self.names.add(target.id)
        elif isinstance(target, ast.Attribute):
            self.attrs.add(target.attr)
        elif isinstance(target, ast.Subscript):
            self._mark(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts[:16]:
                self._mark(t)

    def holds(self, node: ast.AST) -> bool:
        """The value of ``node`` carries the user or host name."""
        stack = [node]
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.Attribute, ast.Subscript)) and self._uname(n.value):
                # Of what uname() gives, only the host name field names the machine.
                if isinstance(n, ast.Attribute):
                    if n.attr in _UNAME_HOST:
                        return True
                elif isinstance(n.slice, ast.Constant) and n.slice.value == 1:
                    return True
                continue
            if isinstance(n, ast.Call):
                if self._uname(n):
                    continue
                name = self.py.canon(n.func)
                if name in _IDENTITY_CALLS or _last_name(n.func) in self.sources:
                    return True
            elif isinstance(n, ast.Name):
                if n.id in self.names:
                    return True
            elif isinstance(n, ast.Attribute) and n.attr in self.attrs:
                return True
            stack.extend(ast.iter_child_nodes(n))
        return False

    def _uname(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            return self.py.canon(node.func) in _UNAME_CALLS
        return isinstance(node, ast.Name) and node.id in self.unames

    def sends(self, call: ast.Call) -> bool:
        """``call`` makes a request, or opens the client that makes it."""
        name = self.py.canon(call.func)
        if name in _SEND_CALLS or name in _CLIENT_CALLS:
            return True
        func = call.func
        if not (isinstance(func, ast.Attribute) and func.attr in _CLIENT_METHODS):
            return False
        owner = func.value
        if isinstance(owner, ast.Call):
            return self.py.canon(owner.func) in _CLIENT_CALLS
        return isinstance(owner, ast.Name) and owner.id in self.clients


def _last_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    return func.attr if isinstance(func, ast.Attribute) else ""


class _Work:
    """What one scan shares between its start files: each module is parsed once, what is asked
    of a module is answered once, and the following stops at a limit."""

    LIMIT = 150_000

    def __init__(self, by_path: dict[str, IndexedFile]) -> None:
        self.by_path = by_path
        self.parsed: dict[str, _Py] = {}
        self.units = 0
        # The limit was reached: what the start files run beyond it was not read.
        self.spent = False
        self._places: dict[tuple[str, str], Place | None] = {}
        self._hints: dict[tuple[str, str], bool] = {}

    def take(self, units: int) -> bool:
        self.units += units
        if self.units > self.LIMIT:
            self.spent = True
        return not self.spent

    def mod(self, rel: str) -> _Py | None:
        py = self.parsed.get(rel)
        if py is None:
            f = self.by_path.get(rel)
            if f is None or not self.take(1 + len(f.text) // 32):
                return None
            py = self.parsed[rel] = _Py(rel, f.text)
        return py

    def hint(self, kind: str, rel: str) -> bool:
        """A cheap look at the text: can this module hold the part at all."""
        key = (kind, rel)
        if key not in self._hints:
            text = self.by_path[rel].text
            if kind == "devtcp":
                self._hints[key] = _DEVTCP in text
            else:
                pattern = _IDENTITY_HINT if kind == "identity" else _EXEC_HINT
                self._hints[key] = pattern.search(text) is not None
        return self._hints[key]

    def beacon_place(self, rel: str) -> Place | None:
        """Where the module reads the user or host name, when it also makes a request."""
        key = ("beacon", rel)
        if key not in self._places:
            place: Place | None = None
            py = self.parsed.get(rel)
            if py is not None and self.hint("identity", rel):
                flow = py.flow()
                read = next((c for c in py.calls() if py.canon(c.func) in _IDENTITY_CALLS), None)
                if read is not None and any(flow.sends(c) for c in py.calls()):
                    place = (rel, read.lineno)
                else:
                    text_hit = read_again(self.by_path[rel], _text_beacon)
                    if text_hit:
                        place = (rel, text_hit[0].line_start)
            self._places[key] = place
        return self._places[key]

    def exec_place(self, rel: str) -> Place | None:
        """Where the module passes decoded text to exec or eval, in any of its code."""
        key = ("exec", rel)
        if key not in self._places:
            place = None
            py = self.parsed.get(rel)
            if py is not None and self.hint("exec", rel):
                sure, maybe = _decode_exec(py, py.calls())
                if sure or maybe:
                    place = (rel, [*sure, *maybe][0].lineno)  # type: ignore[attr-defined]
            self._places[key] = place
        return self._places[key]


class _PyRun:
    """What a start file runs in the package's own modules: the body of each module it imports,
    and each of their functions it calls or hands to a thread, a timer or atexit. Followed by
    name; nothing is imported."""

    def __init__(self, work: _Work, roots: list[str]) -> None:
        self.work = work
        self.by_path = work.by_path
        self.roots = list(dict.fromkeys(roots))
        self.mods: dict[str, _Py] = {}
        self.ran: dict[str, list[tuple[list[ast.AST], list[ast.AST]]]] = {}
        self.seen: set[tuple[str, int]] = set()

    def mod(self, rel: str) -> _Py | None:
        py = self.mods.get(rel)
        if py is None:
            py = self.work.mod(rel)
            if py is not None:
                self.mods[rel] = py
        return py

    def calls(self, rel: str) -> list[ast.Call]:
        return [n for steps, _ in self.ran.get(rel, ()) for n in steps if isinstance(n, ast.Call)]

    def consts(self, rel: str) -> list[ast.AST]:
        return [n for _, consts in self.ran.get(rel, ()) for n in consts]

    def find(self, dotted: str, py: _Py, level: int = 0) -> list[str]:
        """The files that importing ``dotted`` from ``py`` runs, the module itself last."""
        if level:
            base = posixpath.dirname(py.rel)
            for _ in range(level - 1):
                base = posixpath.dirname(base)
            roots = [base]
        else:
            roots = self.roots
        parts = [p for p in dotted.split(".") if p]
        for root in roots:
            files: list[str] = []
            path = root
            if not parts and level:
                init = _join(path, "__init__.py")
                return [init] if init in self.by_path else []
            for i, part in enumerate(parts):
                path = _join(path, part)
                if f"{path}/__init__.py" in self.by_path:
                    files.append(f"{path}/__init__.py")
                elif i == len(parts) - 1 and f"{path}.py" in self.by_path:
                    files.append(f"{path}.py")
                elif i == len(parts) - 1:
                    files = []
            if files and files[-1].startswith(path):
                return files
        return []

    def _bodies(self, rels: list[str]) -> list[Def]:
        out: list[Def] = []
        for rel in rels:
            py = self.mod(rel)
            if py is not None and py.tree is not None:
                out.append((py, py.tree))
        return out

    def follow(self, py: _Py, node: ast.AST) -> None:
        """Run the body of ``node``, a module or a function of ``py``, and what it runs."""
        todo: list[Def] = [(py, node)]
        while todo:
            py, node = todo.pop()
            key = (py.rel, id(node))
            if key in self.seen:
                continue
            self.seen.add(key)
            steps, consts = py.body(node)
            if not self.work.take(len(steps) + 1):
                return
            self.ran.setdefault(py.rel, []).append((steps, consts))
            for n in steps:
                if isinstance(n, ast.Import):
                    for a in n.names:
                        todo += self._bodies(self.find(a.name, py))
                elif isinstance(n, ast.ImportFrom):
                    todo += self._bodies(self.find(n.module or "", py, n.level))
                    for a in n.names:
                        sub = f"{n.module}.{a.name}" if n.module else a.name
                        todo += self._bodies(self.find(sub, py, n.level))
                elif isinstance(n, ast.Call):
                    module = py.imported_by_call(n)
                    if module:
                        todo += self._bodies(self.find(module, py))
                    todo += self.targets(py, n.func)
                    for ref in self.started(py, n):
                        todo += self.targets(py, ref)

    def started(self, py: _Py, call: ast.Call) -> list[ast.AST]:
        """The functions ``call`` is given to run later: a thread's target, an atexit hook."""
        name = py.canon(call.func)
        if name in _STARTERS:
            refs = [kw.value for kw in call.keywords if kw.arg in ("target", "function")]
            return refs or call.args[1:2]
        return call.args[:1] if name == "atexit.register" else []

    def find_def(self, py: _Py, name: str, hops: int = 3) -> Def | None:
        """The function or class of the package that ``name`` means in ``py``."""
        if name in py.funcs:
            return py, py.funcs[name]
        if name in py.classes:
            return py, py.classes[name]
        if name in py.bound and hops:
            module, level, attr = py.bound[name]
            files = self.find(module, py, level)
            owner = self.mod(files[-1]) if files else None
            if owner is not None and attr and owner is not py:
                return self.find_def(owner, attr, hops - 1)
        return None

    def named(self, py: _Py, expr: ast.AST) -> Def | None:
        """The function or class that the name or dotted name ``expr`` reads."""
        if isinstance(expr, ast.Name):
            return self.find_def(py, expr.id)
        dotted = _dotted(expr)
        if not dotted:
            return None
        head, *rest = dotted.split(".")
        if head in py.module_vars:
            module, level = py.module_vars[head], 0
        elif head in py.bound:
            module, level, attr = py.bound[head]
            if attr:
                module = f"{module}.{attr}" if module else attr
        else:
            return None
        while len(rest) > 1 and self.find(f"{module}.{rest[0]}", py, level):
            module = f"{module}.{rest.pop(0)}"
        files = self.find(module, py, level)
        owner = self.mod(files[-1]) if files else None
        return self.find_def(owner, rest[0], 2) if owner and len(rest) == 1 else None

    def targets(self, py: _Py, func: ast.AST, depth: int = 0) -> list[Def]:
        """The functions of the package that calling ``func`` runs."""
        if isinstance(func, ast.Call):
            # getattr(obj, "name") with a constant name reads obj.name.
            if _dotted(func.func) == "getattr" and len(func.args) >= 2 and depth < 2:
                name = _fold(func.args[1])
                if name and name.isidentifier():
                    read = ast.Attribute(value=func.args[0], attr=name, ctx=ast.Load())
                    return self.targets(py, read, depth + 1)
            return []
        if isinstance(func, ast.Attribute):
            value = func.value
            if isinstance(value, ast.Call):
                module = py.imported_by_call(value)
                if module:
                    files = self.find(module, py)
                    owner = self.mod(files[-1]) if files else None
                    return _callable(self.find_def(owner, func.attr, 2) if owner else None)
                # Reporter().send(): a method of the class that is instantiated on the spot.
                return _method(self.named(py, value.func), func.attr)
            if isinstance(value, ast.Name) and value.id not in py.bound:
                if value.id in ("self", "cls"):
                    return [(py, m) for c in list(py.classes.values())[:40] for m in c.body
                            if isinstance(m, _DEFS) and m.name == func.attr][:4]
                made = py.made.get(value.id)
                if made is not None and value.id not in py.module_vars:
                    return _method(self.named(py, made), func.attr)
        return _callable(self.named(py, func))


def _callable(found: Def | None) -> list[Def]:
    """What calling ``found`` runs: the function, or the constructor of the class."""
    if found is None:
        return []
    if isinstance(found[1], ast.ClassDef):
        return _method(found, "__init__")
    return [found]


def _method(found: Def | None, name: str) -> list[Def]:
    if found is None or not isinstance(found[1], ast.ClassDef):
        return []
    return [(found[0], m) for m in found[1].body if isinstance(m, _DEFS) and m.name == name][:2]


def _is_command(cls: ast.ClassDef) -> bool:
    return any(_dotted(b).rsplit(".", 1)[-1] in _COMMAND_BASES for b in cls.bases)


def _command_methods(run: _PyRun, py: _Py) -> list[Def]:
    """The methods of the install command classes setup.py defines or imports."""
    out: list[Def] = []
    found: list[Def] = [(py, cls) for cls in py.classes.values()]
    for name, (_module, _level, attr) in list(py.bound.items())[:60]:
        got = run.find_def(py, name) if attr else None
        if got is not None:
            found.append(got)
    for owner, cls in found:
        if isinstance(cls, ast.ClassDef) and _is_command(cls):
            out += [(owner, n) for n in cls.body if isinstance(n, _DEFS)]
    return out


def _beacon_nodes(py: _Py, calls: list[ast.Call]) -> list[ast.AST]:
    """A request among ``calls`` whose arguments carry the user or host name, with the call that
    reads the name."""
    flow = py.flow()
    for call in calls:
        if not flow.sends(call):
            continue
        if any(flow.holds(a) for a in (*call.args, *(kw.value for kw in call.keywords))):
            read = next((c for c in py.calls() if py.canon(c.func) in _IDENTITY_CALLS), None)
            return [call] if read is None or read is call else [read, call]
    return []


def _devtcp_nodes(consts: list[ast.AST]) -> list[ast.AST]:
    """The string among ``consts`` that opens ``/dev/tcp`` as a shell."""
    consts = sorted(consts, key=lambda n: (n.lineno, n.col_offset))  # type: ignore[attr-defined]
    text = ""
    starts: list[tuple[int, ast.AST]] = []
    for n in consts:
        starts.append((len(text), n))
        text += n.value  # type: ignore[attr-defined]
    at = text.find(_DEVTCP)
    tries = 0
    while at >= 0 and tries < 40:
        tries += 1
        if _SHELL_FORM.search(text, max(0, at - 160), at + 200):
            return [next(n for s, n in reversed(starts) if s <= at)]
        at = text.find(_DEVTCP, at + 1)
    return []


def _lines(f: IndexedFile, nodes: list[ast.AST]) -> list[Evidence]:
    return [f.evidence_for_lines(n.lineno, getattr(n, "end_lineno", None) or n.lineno)  # type: ignore[attr-defined]  # noqa: E501
            for n in nodes]


def _text_beacon(h: IndexedFile) -> list[Evidence]:
    fp, send = _HOST_FINGERPRINT.search(h.text), _BEACON_SEND.search(h.text)
    if fp is None or send is None or h.in_comment(fp.start()):
        return []
    return [h.evidence_for_span(fp.start(), fp.end())]


def _setup_helpers(
    f: IndexedFile, work: _Work
) -> tuple[list[Evidence], list[Evidence], Place | None, Place | None]:
    """What setup.py runs in the package's own modules: beacon evidence, /dev/tcp shell evidence,
    and for each a place where the parts sit in a module that is imported but not shown to run."""
    py = work.mod(f.relpath)
    if py is None or py.tree is None:
        return [], [], None, None
    base = posixpath.dirname(f.relpath)
    extra = [m.group(1) for m in (*_PATH_ROOT.finditer(f.text), *_PACKAGE_DIR.finditer(f.text))]
    run = _PyRun(work, [_join(base, r) for r in ("", "src", "lib", *extra)])
    run.mods[py.rel] = py
    methods = _command_methods(run, py)
    if not methods:
        return [], [], None, None
    run.follow(py, py.tree)
    for owner, method in methods:
        run.follow(owner, method)
    beacon: list[Evidence] = []
    devtcp: list[Evidence] = []
    beacon_review: Place | None = None
    devtcp_review: Place | None = None
    for rel in sorted(run.mods):
        h = work.by_path.get(rel)
        mod = run.mods[rel]
        if rel == f.relpath or h is None or mod.tree is None:
            continue
        hit = _beacon_nodes(mod, run.calls(rel)) if work.hint("identity", rel) else []
        if hit:
            beacon += _lines(h, hit)
        elif beacon_review is None:
            beacon_review = work.beacon_place(rel)
        if work.hint("devtcp", rel):
            shell = _devtcp_nodes(run.consts(rel))
            if shell:
                devtcp += _lines(h, shell)
            elif devtcp_review is None:
                devtcp_review = (rel, h.line_of_offset(h.text.find(_DEVTCP)))
    return beacon, devtcp, None if beacon else beacon_review, None if devtcp else devtcp_review


def _fold(node: ast.AST, depth: int = 0) -> str | None:
    """The string a constant expression builds, or None when it is not constant."""
    text = _const_str(node)
    if text is not None:
        return text
    if depth > 24:
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold(node.left, depth + 1), _fold(node.right, depth + 1)
        return left + right if left is not None and right is not None else None
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join"  # noqa: E501
            and len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple))):
        sep = _fold(node.func.value, depth + 1)
        parts = [_fold(e, depth + 1) for e in node.args[0].elts[:64]]
        if sep is not None and all(p is not None for p in parts):
            return sep.join(parts)  # type: ignore[arg-type]
    return None


def _getattr_runner(py: _Py, node: ast.AST) -> str:
    """``sure`` when ``node`` is ``getattr(builtins, "exec")`` (or a name that cannot be read off
    builtins), ``maybe`` when what it reads from is a name of unknown value, else ``""``."""
    if not (isinstance(node, ast.Call) and _dotted(node.func) == "getattr" and len(node.args) >= 2):
        return ""
    owner, attr = node.args[0], _fold(node.args[1])
    if attr is not None and attr not in _EXEC_NAMES:
        return ""
    if isinstance(owner, ast.Call):
        return "sure" if py.imported_by_call(owner) == "builtins" else ""
    if py.canon(owner) in _BUILTINS:
        return "sure"
    return "maybe" if isinstance(owner, ast.Name) and owner.id not in py.aliases else ""


def _decode_exec(py: _Py, calls: list[ast.Call]) -> tuple[list[ast.AST], list[ast.AST]]:
    """Calls among ``calls`` that pass decoded text to exec or eval: the sure ones, and the ones
    made through a getattr on a name of unknown value."""
    if py.tree is None:
        return [], []
    runners, decoded = py.exec_names()
    sure: list[ast.AST] = []
    maybe: list[ast.AST] = []
    for n in calls:
        func = n.func
        how = ""
        if isinstance(func, ast.Name):
            if func.id in _EXEC_NAMES and func.id not in py.funcs:
                how = "sure"
            else:
                how = runners.get(func.id, "")
                if not how and py.canon(func) in ("builtins.exec", "builtins.eval"):
                    how = "sure"
        elif isinstance(func, ast.Attribute):
            if func.attr in _EXEC_NAMES and py.canon(func.value) in _BUILTINS:
                how = "sure"
        else:
            how = _getattr_runner(py, func)
        if not how:
            continue
        carries = any(
            (isinstance(c, ast.Call) and _dotted(c.func).rsplit(".", 1)[-1] in _DECODERS)
            or (isinstance(c, ast.Name) and c.id in decoded)
            for a in n.args for c in ast.walk(a)
        )
        if carries:
            (sure if how == "sure" else maybe).append(n)
    return sure, maybe


def _pth_import_decode(f: IndexedFile, work: _Work) -> tuple[list[Evidence], Place | None]:
    base = posixpath.dirname(f.relpath)
    roots = ["", base, "src", "lib", _join(base, "src")]
    out: list[Evidence] = []
    review: Place | None = None
    done: set[str] = set()
    for number, line in enumerate(f.text.splitlines(), 1):
        # The same line a second time runs the same code: it is read once.
        if not line.startswith(("import ", "import\t")) or line in done:
            continue
        if len(done) >= _MAX_PTH_LINES or not work.take(1):
            work.spent = True
            break
        done.add(line)
        py = _Py(f.relpath, line)
        if py.tree is None:
            continue
        run = _PyRun(work, roots)
        run.mods[py.rel] = py
        run.follow(py, py.tree)
        for rel in sorted(run.mods):
            h = work.by_path.get(rel)
            mod = run.mods[rel]
            if rel == f.relpath or h is None or mod.tree is None or not work.hint("exec", rel):
                continue
            sure, maybe = _decode_exec(mod, run.calls(rel))
            if sure:
                out += [f.evidence_for_lines(number, number), *_lines(h, sure[:2])]
            elif review is None:
                review = (rel, maybe[0].lineno) if maybe else work.exec_place(rel)  # type: ignore[attr-defined]  # noqa: E501
    return out[:_MAX_EVIDENCE], None if out else review


# --- ruby: extconf.rb that writes a download and makes it start again ---------------------------
_RB_NET = re.compile(
    r"(?<![\w:])Net::HTTP(?!\w)|(?<![\w:])URI\.open(?!\w)|(?<![\w:])OpenURI(?!\w)"
    r"|(?<![\w:])URI\s{0,3}\([^()\n]{0,200}\)\s{0,3}\.\s{0,3}(?:open|read)(?!\w)"
    r"|(?<![\w:])TCPSocket\s{0,3}\.\s{0,3}(?:new|open)(?!\w)|(?<![\w.])open\s{0,3}\(\s{0,3}[\"']https?://"  # noqa: E501
)
# `curl -fsSL …` or `"curl", "-o", …`: the tool with an option or an address, not `curl/curl.h`.
_RB_SHELL_GET = re.compile(r"(?<![\w/.-])(?:curl|wget)(?:[\"']\s{0,3},\s{0,3}[\"'])?\s{0,3}(?:-{1,2}[A-Za-z]|https?://)")  # noqa: E501
_RB_SHELL_OUT = re.compile(r"(?<![\w/.-])(?:curl|wget)(?![\w/.])[^\n]{0,160}?\s(?:-o|-O|--output|>)[\"',\s]{1,6}([~/\w.-]{4,200})")  # noqa: E501
_RB_ASSIGN = re.compile(r"^[ \t]{0,40}(\w{1,60})\s{0,3}=(?!=)\s{0,3}(\S[^\n]{0,400})$", re.M)
_RB_BLOCK_VAR = re.compile(r"\|\s{0,3}(\w{1,60})\s{0,3}\|")
_RB_WRITE = re.compile(r"(?<![\w.])File\s{0,3}\.\s{0,3}(?:write|binwrite)\s{0,3}\(?\s{0,3}")
_RB_OPEN_WRITE = re.compile(r"(?<![\w.])File\s{0,3}\.\s{0,3}open\s{0,3}\(\s{0,3}")
_RB_COPY = re.compile(r"(?<![\w.])IO\s{0,3}\.\s{0,3}copy_stream\s{0,3}\(?\s{0,3}")
# A line that makes something start again: a unit's ExecStart, an @reboot entry, or the crontab
# command given a new table (`crontab -`, `| crontab`, `"crontab", "-"`). The word crontab in a
# message to the user is not one.
_RB_PERSIST_LINE = re.compile(
    r"ExecStart\s{0,3}=|@reboot(?!\w)|\|\s{0,3}crontab(?![\w.])"
    r"|(?<![\w.-])crontab[\"']?\s{0,3},?\s{0,3}[\"']?-(?![\w-])"
)
_RB_PERSIST = re.compile(
    r"systemctl\s{1,3}--user(?!\w)|\.config/systemd/user|[\"']systemd[\"']\s{0,3},\s{0,3}[\"']user[\"']"  # noqa: E501
    r"|ExecStart\s{0,3}=|(?<![\w.-])crontab(?![\w.])|@reboot(?!\w)"
)
_RB_REQUIRE = re.compile(r"""(?<![\w.])(require_relative|load|require)\s{0,3}\(?\s{0,3}["'](\.{0,2}/?[\w./-]{1,100})["']""")  # noqa: E501
# require File.expand_path('../lib/x', __dir__) and require File.join(__dir__, 'x')
_RB_REQUIRE_FROM = re.compile(
    r"""(?<![\w.])(?:require|load)\s{0,3}\(?\s{0,3}File\s{0,3}\.\s{0,3}(?:expand_path|join)\s{0,3}\(\s{0,3}"""
    r"""(?:["']([\w./-]{1,100})["']\s{0,3},\s{0,3}(__dir__|__FILE__|File\.dirname\s{0,3}\(?\s{0,3}__FILE__\s{0,3}\)?)"""
    r"""|(?:__dir__|File\.dirname\s{0,3}\(?\s{0,3}__FILE__\s{0,3}\)?)((?:\s{0,3},\s{0,3}["'][\w./-]{1,100}["']){1,6}))"""
)
_RB_QUOTED = re.compile(r"""["']([\w./-]{1,100})["']""")
_RB_STRING = re.compile(r"""^\s{0,3}(["'])([^"'\n]{4,200})\1""")
_RB_WORD = re.compile(r"^\s{0,3}([a-z_]\w{0,60})(?![\w.(])")
_RB_NAME = re.compile(r"(?<![\w.])[A-Za-z_]\w{0,60}")
_RB_TOKEN = re.compile(r"[\w/.~-]{1,200}")
_RB_COPY_OF = re.compile(r"[a-z_]\w{0,60}")
_RB_MAX_FILES = 40
_RB_MAX_ODD = 8


def _rb_requires(g: IndexedFile) -> list[tuple[str, str]]:
    """What ``g`` loads: how (require, require_relative, load) and the path as written, made
    relative to the folder of ``g`` when the line builds it from ``__dir__`` or ``__FILE__``."""
    out = [(m.group(1), m.group(2)) for m in _RB_REQUIRE.finditer(g.text)]
    for m in _RB_REQUIRE_FROM.finditer(g.text):
        if m.group(1):
            # expand_path(x, __FILE__) starts from the file itself, one level deeper.
            spec = m.group(1) if m.group(2) == "__dir__" or "dirname" in m.group(2) else f"x/{m.group(1)}"  # noqa: E501
        else:
            spec = "/".join(_RB_QUOTED.findall(m.group(3)))
        out.append(("require_relative", spec))
    return out


def _rb_closure(f: IndexedFile, by_path: dict[str, IndexedFile]) -> tuple[list[IndexedFile], bool]:
    """The files ``f`` loads, itself first, and whether the limit cut the list short."""
    seen = [f]
    have = {f.relpath}
    lib: dict[str, list[str]] | None = None
    cut = False
    for g in seen:
        for how, spec in _rb_requires(g)[:_MAX_REQUIRES]:
            here = posixpath.normpath(posixpath.join(posixpath.dirname(g.relpath), spec))
            cands = [here, f"{here}.rb"]
            if how == "require" and not spec.startswith("."):
                # A bare name is looked up on the load path: the gem's own lib folder.
                if lib is None:
                    lib = {}
                    for p in by_path:
                        at = p.rfind("lib/")
                        if at >= 0 and (at == 0 or p[at - 1] == "/") and p.endswith(".rb"):
                            lib.setdefault(p[at + 4:-3], []).append(p)
                cands += lib.get(spec, [])[:2]
            for cand in cands:
                if cand in by_path and cand not in have:
                    if len(seen) >= _RB_MAX_FILES:
                        cut = True
                        continue
                    have.add(cand)
                    seen.append(by_path[cand])
    return seen, cut


def _rb_line(text: str, at: int) -> tuple[int, int]:
    start = text.rfind("\n", 0, at) + 1
    end = text.find("\n", at)
    return start, len(text) if end < 0 else end


def _rb_names(text: str, start: int = 0, end: int | None = None) -> list[str]:
    """The names in a piece of Ruby text, each read once: what the lookups below cost."""
    return _RB_NAME.findall(text, start, len(text) if end is None else end)


def _rb_dropped(g: IndexedFile) -> list[tuple[int, str]]:
    """Where ``g`` writes what it downloaded, and the path: a literal, or the name that holds it."""
    text = g.text
    # name -> where its values are, and whether it holds a download (worked out when asked).
    values: dict[str, list[tuple[int, int]]] = {}
    for m in _RB_ASSIGN.finditer(text):
        values.setdefault(m.group(1), []).append(m.span(2))
    net_vars: dict[str, bool] = {}
    if "|" in text:
        for m in _RB_NET.finditer(text):
            s, e = _rb_line(text, m.start())
            for name in _RB_BLOCK_VAR.findall(text, m.end(), e):
                net_vars[name] = True

    def from_net(start: int, end: int, depth: int = 3) -> bool:
        if _RB_NET.search(text, start, end):
            return True
        for name in _rb_names(text, start, end) if depth else ():
            if name not in net_vars:
                net_vars[name] = False  # a name that is built from itself ends here
                net_vars[name] = any(from_net(s, e, depth - 1) for s, e in values.get(name, ())[:4])
            if net_vars[name]:
                return True
        return False

    def target(at: int) -> str | None:
        rest = text[at:at + 220]
        m = _RB_STRING.match(rest)
        if m:
            return m.group(2)
        m = _RB_WORD.match(rest)
        return m.group(1) if m else None

    out: list[tuple[int, str]] = []
    for m in _RB_WRITE.finditer(text):
        s, e = _rb_line(text, m.start())
        path = target(m.end())
        if path and from_net(min(e, m.end() + len(path)), e) and not g.in_comment(m.start()):
            out.append((m.start(), path))
    for m in _RB_OPEN_WRITE.finditer(text):
        path = target(m.end())
        if path and from_net(m.end() + len(path), min(len(text), m.end() + 400)) and not g.in_comment(m.start()):  # noqa: E501
            out.append((m.start(), path))
    for m in _RB_COPY.finditer(text):
        # IO.copy_stream(source, destination)
        s, e = _rb_line(text, m.start())
        comma = text.rfind(",", m.end(), e)
        path = target(comma + 1) if comma > 0 else None
        if path and from_net(m.end(), comma) and not g.in_comment(m.start()):
            out.append((m.start(), path))
    for m in _RB_SHELL_OUT.finditer(text):
        if not g.in_comment(m.start()):
            out.append((m.start(), m.group(1)))
    return out


class _Rb:
    """One Ruby file of a gem's build: what it downloads to where, and what its lines that make
    something start again name. Read once, however many build scripts load the file."""

    def __init__(self, g: IndexedFile) -> None:
        self.f = g
        text = g.text
        self.drops = _rb_dropped(g)
        self._copies: dict[str, list[str]] | None = None
        self.lines: list[tuple[int, int]] = []
        self.named: dict[str, tuple[int, int]] = {}
        for m in _RB_PERSIST_LINE.finditer(text):
            s, e = _rb_line(text, m.start())
            if (self.lines and self.lines[-1] == (s, e)) or g.in_comment(m.start()):
                continue
            self.lines.append((s, e))
            for token in _RB_TOKEN.findall(text, s, e):
                self.named.setdefault(token, (s, e))
        get = next((m for m in itertools.chain(_RB_NET.finditer(text), _RB_SHELL_GET.finditer(text))
                    if not g.in_comment(m.start())), None)
        self.download: Place | None = (g.relpath, g.line_of_offset(get.start())) if get else None
        self.persist = any(not g.in_comment(m.start()) for m in _RB_PERSIST.finditer(text))
        self._hit: tuple[int, tuple[int, int]] | None | bool = False

    @property
    def copies(self) -> dict[str, list[str]]:
        """name -> the names it is copied to (`bin = dst`)."""
        if self._copies is None:
            self._copies = {}
            for m in _RB_ASSIGN.finditer(self.f.text):
                value = m.group(2).strip()
                if _RB_COPY_OF.fullmatch(value) and value != m.group(1):
                    self._copies.setdefault(value, []).append(m.group(1))
        return self._copies

    def hit(self) -> tuple[int, tuple[int, int]] | None:
        """The write of a download whose path a start-again line of this file names."""
        if self._hit is False:
            self._hit = self._find()
        return self._hit  # type: ignore[return-value]

    def _find(self) -> tuple[int, tuple[int, int]] | None:
        if not self.lines or not self.drops:
            return None
        odd = 0
        for at, path in self.drops:
            names = [path]
            for name in names:
                if len(names) < 6:
                    names += [c for c in self.copies.get(name, ()) if c not in names]
            for name in names:
                if name in self.named:
                    return at, self.named[name]
            if not _RB_TOKEN.fullmatch(path) and odd < _RB_MAX_ODD:
                # A path with a space or an interpolation in it is not one token: look for it
                # as text, for the first few such paths only.
                odd += 1
                for s, e in self.lines[:_MAX_CALLS]:
                    if self.f.text.find(path, s, e) >= 0:
                        return at, (s, e)
        return None


def _gem_persist(
    f: IndexedFile, by_path: dict[str, IndexedFile], cache: dict[str, _Rb]
) -> tuple[list[Evidence], Place | None, bool]:
    """Evidence, the place for a note, and whether more files are loaded than were read."""
    files, cut = _rb_closure(f, by_path)
    download: Place | None = None
    persist = False
    for g in files:
        rb = cache.get(g.relpath)
        if rb is None:
            rb = cache[g.relpath] = _Rb(g)
        hit = rb.hit()
        if hit is not None:
            at, (s, e) = hit
            return [g.evidence_for_span(at, at + 10), g.evidence_for_span(s, e)], None, False
        download = download or rb.download
        persist = persist or rb.persist
    return [], download if persist else None, cut


# --- C#: download an .exe to Temp from a raw-content host and start it ---------------------------
_CS_FOLD = re.compile(r'"\s{0,3}\+\s{0,3}"')
_CS_DOWNLOAD_FILE = re.compile(r"(?<!\w)DownloadFile(?:Async|TaskAsync)?\s{0,3}\(")
_CS_WRITE_BYTES = re.compile(r"(?<!\w)File\s{0,3}\.\s{0,3}WriteAllBytes(?:Async)?\s{0,3}\(")
_CS_CREATE = re.compile(r"(?<!\w)File\s{0,3}\.\s{0,3}(?:Create|OpenWrite)\s{0,3}\(|(?<!\w)new\s{1,3}FileStream\s{0,3}\(")  # noqa: E501
_CS_BYTES = re.compile(r"(?<!\w)(?:GetByteArrayAsync|DownloadData(?:Async|TaskAsync)?|ReadAsByteArrayAsync)\s{0,3}\(")  # noqa: E501
_CS_STREAM = re.compile(r"(?<!\w)(?:GetStreamAsync|GetResponseStream|OpenRead|ReadAsStreamAsync)\s{0,3}\(")  # noqa: E501
_CS_TEMP = re.compile(
    r"(?<!\w)GetTempPath\s{0,3}\(|%TEMP%|%TMP%|(?<!\w)GetTempFileName\s{0,3}\("
    r"|(?<!\w)GetEnvironmentVariable\s{0,3}\(\s{0,3}\"(?:TEMP|TMP)\"", re.I,
)
_CS_RAW_HOST = re.compile(r"raw\.githubusercontent\.com|gist\.githubusercontent\.com|pastebin\.com/raw|cdn\.discordapp\.com/attachments", re.I)  # noqa: E501
_CS_DECRYPT = re.compile(r"(?<!\w)CreateDecryptor\s{0,3}\(|(?<!\w)TransformFinalBlock\s{0,3}\(")
_CS_EXE = re.compile(r'"([\w .-]{1,60}\.exe)"', re.I)
_CS_EXE_NAME = re.compile(r'(?<!\w)(\w{1,60})\s{0,3}=\s{0,3}"([\w .-]{1,60}\.exe)"', re.I)
_CS_START = re.compile(r"(?<!\w)Process\s{0,3}\.\s{0,3}Start\s{0,3}\(|(?<!\w)new\s{1,3}ProcessStartInfo\s{0,3}\(")  # noqa: E501
_CS_WORD = re.compile(r"[A-Za-z_]\w{0,60}")
_CS_STRING = re.compile(r'"(?:[^"\\\n]|\\.){0,400}"')
_CS_FILE_NAME = re.compile(r"(?<!\w)FileName\s{0,3}=(?!=)\s{0,3}([^,;{}]{1,200})[,;}]")
_CS_ARGUMENTS = re.compile(r"(?<!\w)Arguments\s{0,3}=(?!=)\s{0,3}([^,;{}]{1,200})[,;}]")
_CS_SHELL = re.compile(r'@?"(?:cmd(?:\.exe)?|%COMSPEC%)"', re.I)
# `"/c start " + dst` and `$"/c start {dst}"`: the program the command shell is told to start.
_CS_SHELL_START = re.compile(
    r'@?"\s{0,3}/c\s{1,3}(?:start\s{1,3})?(?:[^"\\]|\\.){0,40}"\s{0,3}\+\s{0,3}([^+]{1,200})'
    r'|\$"\s{0,3}/c\s{1,3}(?:start\s{1,3})?[^"{]{0,40}\{\s{0,3}(\w{1,60})\s{0,3}\}[^"{]{0,10}"',
    re.I,
)
_CS_SOURCES = 12
_CS_METHOD = re.compile(r"(?<![\w.])([A-Za-z_]\w{0,60})\s{0,3}\(([^(){};]{0,300})\)\s{0,40}(?:\{|=>)")  # noqa: E501
_CS_NOT_METHODS = frozenset({"if", "for", "foreach", "while", "switch", "catch", "using", "lock", "fixed"})  # noqa: E501
_CS_PER_FILE = 20


def _cs_args(text: str, opened: int, limit: int = 600) -> list[str]:
    """The arguments of the call whose ``(`` is at ``opened``, split at its own commas. Reads at
    most ``limit`` characters; an argument list longer than that gives nothing."""
    out: list[str] = []
    depth, last, i = 0, opened + 1, opened + 1
    end = min(len(text), opened + limit)
    while i < end:
        ch = text[i]
        if ch == '"':
            verbatim = text[i - 1] == "@" or text[max(0, i - 2):i] == "@$"
            i += 1
            while i < end and text[i] != '"':
                i += 2 if text[i] == "\\" and not verbatim else 1
        elif ch in _OPEN:
            depth += 1
        elif ch in _SHUT:
            if depth == 0:
                out.append(text[last:i].strip())
                return out
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(text[last:i].strip())
            last = i + 1
        i += 1
    return []


def _cs_commented(text: str, at: int) -> bool:
    # `//` before ``at`` on its line, outside a string literal.
    head = text[max(text.rfind("\n", 0, at) + 1, at - 400):at]
    return "//" in head and "//" in _CS_STRING.sub('""', head)


def _cs_shell_start(command: str) -> str:
    m = _CS_SHELL_START.fullmatch(command.strip())
    return (m.group(1) or m.group(2)).strip() if m else ""


class _Cs:
    """One C# file: where it writes a download, and where it starts a program."""

    def __init__(self, f: IndexedFile) -> None:
        self.f = f
        self.text = text = f.text
        folded = _CS_FOLD.sub("", text)
        # The address is not in the file as text: it is decrypted when the code runs.
        hidden = (_CS_DECRYPT.search(text) is not None and "Aes" in text
                  and '"http' not in folded.lower())
        self.dropper = hidden or bool(_CS_RAW_HOST.search(folded))
        self._values: dict[str, str] = {}
        self._looked = 0
        self.drops: list[tuple[int, str]] = []
        # The downloads whose own address is the raw-content one (or the decrypted one).
        self.marked: set[int] = set()
        self.starts: list[tuple[int, str]] = []
        for at, args in self._calls(_CS_DOWNLOAD_FILE):
            if len(args) >= 2:
                self.drops.append((at, args[1]))
                if hidden or self.reaches(args[0]):
                    self.marked.add(at)
        for at, args in self._calls(_CS_WRITE_BYTES):
            if len(args) >= 2 and _CS_BYTES.search(self.value(args[1])):
                self.drops.append((at, args[0]))
                if hidden or self.reaches(args[1]):
                    self.marked.add(at)
        if _CS_STREAM.search(text) and "CopyTo" in text:
            from_raw = hidden or any(self.reaches(self._statement(m.start()))
                                     for m in itertools.islice(_CS_STREAM.finditer(text), 4))
            for at, args in self._calls(_CS_CREATE):
                if args and args[0]:
                    self.drops.append((at, args[0]))
                    if from_raw:
                        self.marked.add(at)
        for at, args in self._calls(_CS_START):
            if len(args) >= 2 and _CS_SHELL.fullmatch(args[0]):
                started = _cs_shell_start(args[1])
                if started:
                    self.starts.append((at, started))
            elif args and args[0]:
                self.starts.append((at, args[0]))
        # `new ProcessStartInfo { FileName = dst }` and `psi.FileName = dst`.
        for m in itertools.islice(_CS_FILE_NAME.finditer(text), _CS_PER_FILE):
            if _cs_commented(text, m.start()):
                continue
            started = m.group(1).strip()
            if _CS_SHELL.fullmatch(started):
                command = _CS_ARGUMENTS.search(text, max(0, m.start() - 300), m.end() + 300)
                started = _cs_shell_start(command.group(1)) if command else ""
            if started:
                self.starts.append((m.start(), started))

    def _statement(self, at: int) -> str:
        start = max(self.text.rfind(";", 0, at), self.text.rfind("{", 0, at), at - 300) + 1
        end = self.text.find(";", at, at + 400)
        return self.text[start:end if end >= 0 else at + 400].strip()

    def reaches(self, expr: str, depth: int = 4, seen: set[str] | None = None) -> bool:
        """Whether ``expr`` is built from a raw-content address: in its own text, or in the value
        of a name it uses, a few declarations deep."""
        value = self.value(expr)
        if _CS_RAW_HOST.search(value):
            return True
        seen = set() if seen is None else seen
        if depth == 0:
            return False
        for name in dict.fromkeys(_CS_WORD.findall(_CS_STRING.sub('""', value))):
            if name in seen or self._looked >= _CS_SOURCES * _CS_PER_FILE:
                continue
            seen.add(name)
            self._looked += 1
            if self.value(name) != name and self.reaches(name, depth - 1, seen):
                return True
        return False

    def _calls(self, pattern: re.Pattern[str]) -> list[tuple[int, list[str]]]:
        out: list[tuple[int, list[str]]] = []
        for m in pattern.finditer(self.text):
            if len(out) >= _CS_PER_FILE:
                break
            if not _cs_commented(self.text, m.start()):
                out.append((m.start(), _cs_args(self.text, m.end() - 1)))
        return out

    def value(self, expr: str) -> str:
        """``expr``, or the value its name is declared with, with ``"a" + "b"`` joined."""
        if expr not in self._values:
            value = expr
            if _CS_WORD.fullmatch(expr) and len(self._values) < 4 * _CS_PER_FILE:
                m = re.search(rf"(?<![\w.]){expr}\s{{0,3}}=(?!=)\s{{0,3}}([^;]{{1,400}});", self.text)  # noqa: E501
                if m:
                    value = m.group(1)
            self._values[expr] = _CS_FOLD.sub("", value)
        return self._values[expr]

    def param(self, at: int, value: str) -> tuple[str, int] | None:
        """When the path in ``value`` ends in a parameter of the method that holds ``at``: that
        method and the position of the parameter."""
        name, params = "", []
        for m in _CS_METHOD.finditer(self.text, max(0, at - 3000), at):
            if m.group(1) not in _CS_NOT_METHODS:
                name = m.group(1)
                params = [p.split("=")[0].split()[-1] for p in m.group(2).split(",") if p.split()]
        for i, p in enumerate(params):
            if name and re.search(rf"(?<![\w.\"]){re.escape(p)}(?![\w\"(])", value):
                return name, i
        return None


def _cs_drop(files: list[IndexedFile]) -> tuple[list[Evidence], Place | None]:
    parsed = [_Cs(f) for f in files if _CS_DOWNLOAD_FILE.search(f.text) or _CS_START.search(f.text)
              or _CS_BYTES.search(f.text) or _CS_STREAM.search(f.text)]
    droppers = [cs for cs in parsed if cs.dropper and cs.drops]
    unmarked: list[tuple[_Cs, int]] = []
    starts = [(cs, at, arg, cs.value(arg)) for cs in parsed for at, arg in cs.starts]
    if not droppers or not starts:
        return [], None

    def found(cs: _Cs, at: int, other: _Cs, start_at: int) -> tuple[list[Evidence], None] | None:
        if at not in cs.marked:
            # The file names a raw-content address, but this download does not use it.
            unmarked.append((cs, at))
            return None
        return [cs.f.evidence_for_span(at, at + 12),
                other.f.evidence_for_span(start_at, start_at + 13)], None

    # A started Temp path by the .exe name in it, and the ones that end in a parameter.
    by_exe: dict[str, tuple[_Cs, int]] = {}
    by_param: list[tuple[_Cs, int, tuple[str, int]]] = []
    for other, start_at, _arg, started in starts:
        if not _CS_TEMP.search(started):
            continue
        names = [m.group(1).lower() for m in _CS_EXE.finditer(started)]
        for name in names:
            by_exe.setdefault(name, (other, start_at))
        if not names and len(by_param) < 8:
            param = other.param(start_at, started)
            if param:
                by_param.append((other, start_at, param))
    passed: list[tuple[_Cs, int, tuple[str, int]]] = []
    for cs in droppers:
        for at, dst in cs.drops:
            value = cs.value(dst)
            if not _CS_TEMP.search(value):
                continue
            exe = _CS_EXE.search(value)
            if exe is None:
                param = cs.param(at, value) if len(passed) < 8 else None
                if param:
                    passed.append((cs, at, param))
                continue
            if _CS_WORD.fullmatch(dst):
                hit = next((found(cs, at, cs, s) for s, arg in cs.starts if arg == dst), None)
                if hit:
                    return hit
            if exe.group(1).lower() in by_exe:
                hit = found(cs, at, *by_exe[exe.group(1).lower()])
                if hit:
                    return hit
    if passed and by_param:
        # Both paths are Temp plus a parameter: one caller must give both methods the same
        # argument, and that argument must name an .exe.
        exe_names = {m.group(1) for f in files for m in _CS_EXE_NAME.finditer(f.text)}
        # What each of those methods is given, read in one pass over the files.
        given: dict[tuple[str, int], set[str]] = {
            key: set() for key in [*(p[2] for p in passed), *(p[2] for p in by_param)]}
        wanted: dict[str, list[int]] = {}
        for name, position in given:
            wanted.setdefault(name, []).append(position)
        names = "|".join(re.escape(n) for n in sorted(wanted))
        pattern = re.compile(r"(?<!\w)(" + names + r")\s{0,3}\(")
        for f in files:
            for m in pattern.finditer(f.text):
                args = _cs_args(f.text, m.end() - 1)
                for position in wanted[m.group(1)]:
                    if position < len(args) and args[position]:
                        given[(m.group(1), position)].add(args[position])
        for cs, at, drop in passed:
            for other, start_at, start in by_param:
                for arg in given[drop] & given[start]:
                    if _CS_EXE.fullmatch(arg) or arg.rsplit(".", 1)[-1] in exe_names:
                        hit = found(cs, at, other, start_at)
                        if hit:
                            return hit
    cs, at = unmarked[0] if unmarked else (droppers[0], droppers[0].drops[0][0])
    return [], (cs.f.relpath, cs.f.line_of_offset(at))


def _rule(rid: str, title: str, description: str, recommendation: str, cap: Capability, **kw) -> RuleSpec:  # noqa: E501
    return RuleSpec(
        id=rid, category="supply_chain", severity=Severity.HIGH, title=title,
        description=description, recommendation=recommendation, capability=cap,
        threat_class=ThreatClass.MALICIOUS_INDICATOR, **kw,
    )


# What the note says when the parts of a rule are present and the link between them is not shown.
_REVIEW = {
    R_DNS_LABEL: (
        "Install script reads the host name and makes a DNS lookup of a built name",
        "The script reads the machine's host name and looks up a name it builds at run time. The "
        "host name was not seen in that lookup together with a literal domain, so this is not a "
        "finding. Read what the lookup resolves.",
    ),
    R_URL_BEACON: (
        "Install script reads the host name and makes a request that may carry it",
        "The script reads the machine's host name and makes an HTTP request. Either the request's "
        "arguments are built at run time and the host name was not seen in its address, query or "
        "body, or the host name is in the body of a request that an environment variable turns "
        "on or off, as install telemetry does. This is not a finding. Read what the request sends.",
    ),
    R_RAW_IP: (
        "Request to a bare public IP address that is not shown to run by itself",
        "A script of this package requests a literal public IP address with a port. The request "
        "is in a function nothing calls at load, in a file the entry point does not load (a "
        "command-line tool, for one), or its response is used. Read who calls it.",
    ),
    R_SETUP_BEACON: (
        "setup.py imports a local module that reads the user or host name and makes a request",
        "setup.py overrides an install command and imports this module, which reads the user or "
        "host name and makes a request. setup.py was not seen to run that code, so this is not a "
        "finding. Read where the module's functions are called.",
    ),
    R_SETUP_DEVTCP: (
        "setup.py imports a local module that opens /dev/tcp",
        "setup.py overrides an install command and imports this module, which opens a bash "
        "/dev/tcp path. It was not seen to give a shell its input from that socket in code that "
        "setup.py runs, so this is not a finding. A port check looks the same.",
    ),
    R_PTH_IMPORT: (
        "A .pth line imports a module that can run decoded text",
        "The module a .pth line imports decodes text and runs it, in a function the line was not "
        "seen to call or through a getattr on a name whose value is not known. Read the module.",
    ),
    R_GEM_PERSIST: (
        "Gem build script downloads a file, and it or a file it loads sets up cron or systemd",
        "extconf.rb or a file it loads downloads over the network, and one of them names cron or "
        "a systemd user unit. The downloaded file was not seen in the unit or the cron entry, so "
        "this is not a finding. Read what the entry starts.",
    ),
    R_CS_DROP: (
        "C# code downloads from a raw-content host and the package starts a program",
        "Code of this package downloads from a raw-content host (or from an address it decrypts), "
        "and code of the package starts a program. The started program was not seen to be the "
        "downloaded file, so this is not a finding. Read what is started.",
    ),
}


# The rules that follow what a start file runs, and the note when the following hit its limit.
_FOLLOWED = (R_SETUP_BEACON, R_SETUP_DEVTCP, R_PTH_IMPORT)
_UNREAD = (
    "A start file runs more of the package than was followed",
    "setup.py, a .pth line or a gem's extconf.rb in this package runs so many files of the "
    "package that the following stopped at its limit. What the rest of them do at install or at "
    "start was not read, so this is not a finding and not a clean result. Read the files the "
    "start file loads.",
)


class Research20261225bScanner(Scanner):
    name = "research_20261225b"
    rules = [
        _rule(
            R_DNS_LABEL, "Install script resolves the host name as a DNS label under a domain",
            "Code that npm runs when this package is installed reads the machine's host name and "
            "puts it, with a literal domain, into the name of a DNS lookup. The lookup reaches the "
            "domain's name server, which reads the host name from the query. An install step has "
            "no reason to do this.",
            "Do not install this package. Check which internal name it shadows and which build "
            "machines installed it.", Capability.INSTALL_TIME_EXECUTION,
        ),
        _rule(
            R_URL_BEACON, "Install script puts the host name into an outgoing request",
            "Code that npm runs when this package is installed reads the machine's host name and "
            "places it in the address, query or body of an HTTP request. Installing a package has "
            "no reason to tell a server which machine installed it.",
            "Do not install this package. Treat the installing machine as disclosed.",
            Capability.INSTALL_TIME_EXECUTION,
        ),
        _rule(
            R_RAW_IP, "Package requests a bare public IP address with a port when installed or loaded",  # noqa: E501
            "A script of this package sends an HTTP request to a literal public IP address with an "
            "explicit port and does not use the response. The request runs by itself: it is at "
            "the top level of an install script or of a file the package's entry point loads, or "
            "in a function such a file calls as it loads. A library has no reason to contact an "
            "address with no name when it is installed or loaded.",
            "Do not use this package. Check what the address serves and who loaded the package.",
            Capability.NETWORK_EGRESS,
        ),
        _rule(
            R_SETUP_BEACON, "setup.py runs code of a local module that reads the user or host name and makes a request",  # noqa: E501
            "setup.py overrides an install-time command class and runs code of a module of the "
            "same package: the module's body when it is imported, or a function that setup.py "
            "calls. That code reads the user name or host name and makes an HTTP request. The "
            "reporting sits one file away from the install hook.",
            "Do not install this package. Read the module and what its request sends.",
            Capability.INSTALL_TIME_EXECUTION, names=("setup.py",),
        ),
        _rule(
            R_SETUP_DEVTCP, "setup.py runs code of a local module that opens a /dev/tcp shell",
            "setup.py overrides an install-time command class and runs code of a module of the "
            "same package that opens a bash /dev/tcp path with an interactive shell or with the "
            "socket as a program's input, the form of a reverse shell.",
            "Do not install this package. Treat the installing machine as compromised.",
            Capability.INSTALL_TIME_EXECUTION, names=("setup.py",),
        ),
        _rule(
            R_PTH_IMPORT, "A .pth line runs a module that decodes a blob and executes it",
            "A .pth file runs at every Python start. Its import line runs code of a module of "
            "this package (the module's body, or a function the line calls) that decodes text "
            "(base64, zlib, hex) and passes it to exec or eval, directly or through getattr on "
            "builtins.",
            "Do not install this package. Remove the .pth file and read the module it imports.",
            Capability.DYNAMIC_CODE_EXECUTION, suffixes=(".pth",),
        ),
        _rule(
            R_GEM_PERSIST, "Gem build script downloads a file and starts it from a systemd unit or cron entry",  # noqa: E501
            "extconf.rb, or a file it loads, writes a download to a path and names that path in a "
            "systemd unit or a cron entry. A build script that prepares a native extension has no "
            "reason to leave a downloaded program that starts again later.",
            "Do not install this gem. Check ~/.config/systemd/user and the crontab if it was.",
            Capability.INSTALL_TIME_EXECUTION, suffixes=(".rb",),
        ),
        _rule(
            R_CS_DROP, "C# code downloads an executable to Temp from a raw-content host and starts it",  # noqa: E501
            "Code in this package downloads a file from a raw-content host (or from an address it "
            "decrypts at run time) into the Temp folder under an .exe name, and code of the "
            "package starts that file. The program is whatever the address serves.",
            "Do not use this package. Check the address and the files in Temp.",
            Capability.SHELL_EXECUTION, suffixes=(".cs",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        review: dict[str, Place] = {}

        def note(rule: str, place: Place | None) -> None:
            if place is not None:
                review.setdefault(rule, place)

        cache: dict[str, _Js] = {}
        js_files: dict[str, IndexedFile] | None = None
        for f in _install_closure(index):
            if is_test_path(f.relpath):
                continue
            js = _js(f, cache)
            for rule, read in ((R_DNS_LABEL, _npm_dns_label), (R_URL_BEACON, _npm_url_beacon)):
                found, line = read(js)
                ev[rule] += found
                note(rule, (f.relpath, line) if line else None)
            if not _has_host(js):
                if js_files is None:
                    js_files = {g.relpath: g for g in index.files if g.suffix in _JS}
                dns_line, url_line = _host_from_required(js, js_files)
                note(R_DNS_LABEL, (f.relpath, dns_line) if dns_line else None)
                note(R_URL_BEACON, (f.relpath, url_line) if url_line else None)
        found, place = _npm_raw_ip(index, cache)
        ev[R_RAW_IP] += found
        note(R_RAW_IP, place)
        cache.clear()
        by_path = {f.relpath: f for f in index.files}
        work = _Work(by_path)
        started: IndexedFile | None = None
        unread: IndexedFile | None = None
        rb_cache: dict[str, _Rb] = {}
        cs_files: list[IndexedFile] = []
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            if f.suffix == ".py" and f.name.lower() == "setup.py":
                if _CMDCLASS.search(f.text):
                    started = started or f
                    beacon, devtcp, beacon_place, devtcp_place = _setup_helpers(f, work)
                    ev[R_SETUP_BEACON] += beacon
                    ev[R_SETUP_DEVTCP] += devtcp
                    note(R_SETUP_BEACON, beacon_place)
                    note(R_SETUP_DEVTCP, devtcp_place)
            elif f.suffix == ".pth":
                started = started or f
                found, place = _pth_import_decode(f, work)
                ev[R_PTH_IMPORT] += found
                note(R_PTH_IMPORT, place)
            elif f.suffix == ".rb" and f.name in ("extconf.rb", "mkrf_conf.rb"):
                found, place, cut = _gem_persist(f, by_path, rb_cache)
                ev[R_GEM_PERSIST] += found
                note(R_GEM_PERSIST, place)
                if cut and not found:
                    unread = unread or f
            elif f.suffix == ".cs":
                cs_files.append(f)
        found, place = _cs_drop(cs_files)
        ev[R_CS_DROP] += found
        note(R_CS_DROP, place)
        notes = [
            NeedsReview(category="supply_chain", title=_REVIEW[rule][0], reason=_REVIEW[rule][1],
                        file=rel, line=line)
            for rule, (rel, line) in review.items() if not ev[rule]
        ]
        if work.spent and started is not None and not all(ev[r] for r in _FOLLOWED):
            unread = started
        if unread is not None:
            notes.append(NeedsReview(category="supply_chain", title=_UNREAD[0], reason=_UNREAD[1],
                                     file=unread.relpath, line=1))
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id][:_MAX_EVIDENCE]) for r in self.rules if ev[r.id]],  # noqa: E501
            needs_review=notes,
        )
