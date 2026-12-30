"""Shapes from the 2026-12-30 research.

* ``ST-JS-SECRET-ENV-FILTER-SEND``: JavaScript picks the environment variables whose names say
  secret (TOKEN, SECRET, PASSPHRASE, MNEMONIC, SEED, PRIVATE ...) and the picked values reach a
  network request to a hard-coded remote address, in the same function, through a variable, or
  through a helper that sends. A filter that drops those names (a redactor) is not matched.
* ``ST-NPM-JSFUCK-ENTRY``: a file made of nothing but ``[]()!+`` characters (JSFuck, a
  self-evaluating encoding) that an npm install script runs, or that ``main`` / ``exports`` /
  ``bin`` names, or that one of those files requires.
* ``ST-NPM-CRYPTO-WRAPPER-LEAK``: a function named like a Node ``crypto`` call (``randomBytes``,
  ``createPrivateKey``, ``scrypt`` ...) calls the real one and sends its output to a remote
  address, directly or through a helper that sends.
* ``ST-GEM-YARDOPTS-LOAD-NET``: a gem's ``.yardopts`` names a Ruby file with ``--load`` that is
  shipped in the gem and reaches the network, a package registry key endpoint, a credential file or
  the ``.yardopts`` itself. The documentation builder runs that file.

Detection reads text; nothing is run or imported.
"""

from __future__ import annotations

import posixpath
import re

from skilltotal import bounded_json
from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_ENV_FILTER = "ST-JS-SECRET-ENV-FILTER-SEND"  # nosec B105 - rule id, not a credential
R_JSFUCK = "ST-NPM-JSFUCK-ENTRY"  # nosec B105 - rule id, not a credential
R_CRYPTO_WRAPPER = "ST-NPM-CRYPTO-WRAPPER-LEAK"  # nosec B105 - rule id, not a credential
R_YARDOPTS = "ST-GEM-YARDOPTS-LOAD-NET"  # nosec B105 - rule id, not a credential

_JS = (".js", ".mjs", ".cjs")
_MAX_EVIDENCE = 4
_NAME = r"[A-Za-z_$][\w$]{0,40}"

_REMOTE_URL = re.compile(
    r"""["'`]https?://(?!(?:localhost|127\.|0\.0\.0\.0|\[::1\]))[^"'`\s]{3,200}""", re.I
)

# --- helpers shared by the JavaScript rules -----------------------------------------------------
_REQUEST = re.compile(
    r"(?<![\w$.])(?:fetch|axios(?:\s{0,3}\.\s{0,3}\w{1,10})?|got(?:\s{0,3}\.\s{0,3}\w{1,10})?)"
    r"\s{0,3}\(|\bhttps?\s{0,3}\.\s{0,3}(?:get|request)\s{0,3}\("
    r"|\bsendBeacon\s{0,3}\(|\bXMLHttpRequest\b"
    r"|\brequire\s{0,3}\(\s{0,3}[\"'](?:node:)?https?[\"']\s{0,3}\)\s{0,3}\.\s{0,3}(?:get|request)\s{0,3}\("
)
_STREAM_CONTEXT = re.compile(r"\.\s{0,3}request\s{0,3}\(|\bnet\s{0,3}\.\s{0,3}connect\b")
_STREAM_WRITE = re.compile(r"\.\s{0,3}(?:end|write)\s{0,3}\(")
_FN_HEAD = re.compile(
    rf"(?:async\s{{1,3}})?function\s{{0,3}}\*?\s{{0,3}}(?P<a>{_NAME})\s{{0,3}}\("
    rf"|(?:const|let|var)\s{{1,3}}(?P<b>{_NAME})\s{{0,3}}=\s{{0,3}}(?:async\s{{1,3}})?"
    rf"(?:function\b[^(\n]{{0,40}}\(|\([^()\n]{{0,120}}\)\s{{0,3}}=>|{_NAME}\s{{0,3}}=>)"
    rf"|(?:module\s{{0,3}}\.\s{{0,3}})?exports\s{{0,3}}\.\s{{0,3}}(?P<c>{_NAME})\s{{0,3}}=\s{{0,3}}"
    rf"(?:async\s{{1,3}})?(?:function\b[^(\n]{{0,40}}\(|\([^()\n]{{0,120}}\)\s{{0,3}}=>|{_NAME}\s{{0,3}}=>)"
    rf"|(?P<d>{_NAME})\s{{0,3}}:\s{{0,3}}(?:async\s{{1,3}})?"
    rf"(?:function\b[^(\n]{{0,40}}\(|\([^()\n]{{0,120}}\)\s{{0,3}}=>)"
)
_MAX_BODY = 6000
_ASSIGNED = re.compile(
    rf"(?:const|let|var)\s{{1,3}}(?P<n>{_NAME})\s{{0,3}}=\s{{0,3}}(?P<rhs>[^;\n]{{1,300}})"
)
_MEMBER_SET = re.compile(rf"(?<![\w$.])(?P<n>{_NAME})\s{{0,3}}(?:\[[^\]\n]{{1,60}}\]|\.{_NAME})\s{{0,3}}=(?!=)")  # noqa: E501
_PUSHED = re.compile(rf"(?<![\w$.])(?P<n>{_NAME})\s{{0,3}}\.\s{{0,3}}(?:push|set|add)\s{{0,3}}\(")


def _close(text: str, open_at: int, limit: int = 900) -> int:
    """The offset after the bracket closing the one at ``open_at`` (the end of the window when it
    does not close in ``limit`` characters)."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack: list[str] = []
    end = min(len(text), open_at + limit)
    for k in range(open_at, end):
        ch = text[k]
        if ch in pairs:
            stack.append(pairs[ch])
        elif stack and ch == stack[-1]:
            stack.pop()
            if not stack:
                return k + 1
    return end


def _functions(text: str) -> list[tuple[str, int, int]]:
    """(name, body start, body end) of each named function, arrow function or property function."""
    out: list[tuple[str, int, int]] = []
    for m in _FN_HEAD.finditer(text):
        name = m.group("a") or m.group("b") or m.group("c") or m.group("d")
        at = m.end()
        if m.group("a"):
            at = _close(text, m.end() - 1, 400)
        k = at
        while k < len(text) and text[k] in " \t\r\n":
            k += 1
        if text[k : k + 1] == "{":
            out.append((name, k, _close(text, k, _MAX_BODY)))
        elif m.group("a") is None:
            stop = text.find("\n", k, k + 400)
            out.append((name, k, stop if stop >= 0 else min(len(text), k + 400)))
    return out


def _enclosing(fns: list[tuple[str, int, int]], at: int) -> tuple[str, int, int] | None:
    best = None
    for fn in fns:
        if fn[1] <= at < fn[2] and (best is None or fn[1] > best[1]):
            best = fn
    return best


def _mentions(expr: str, names: set[str], fns: set[str]) -> bool:
    for n in names:
        if re.search(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", expr):
            return True
    return any(re.search(rf"(?<![\w$.]){re.escape(n)}\s{{0,3}}\(", expr) for n in fns)


def _propagate(text: str, names: set[str], fns: set[str], start: int, end: int) -> set[str]:
    """``names`` plus every ``const y = <expression that reads one of them>`` in the span."""
    names = set(names)
    for _ in range(3):
        grown = False
        for m in _ASSIGNED.finditer(text, start, end):
            if m.group("n") not in names and _mentions(m.group("rhs"), names, fns):
                names.add(m.group("n"))
                grown = True
        if not grown:
            break
    return names


def _senders(index: FileIndex) -> dict[str, bool]:
    """Names of functions that make a network request to a remote address written in their file."""
    out: dict[str, bool] = {}
    for f in index.files:
        if f.suffix not in _JS or is_test_path(f.relpath) or not _REMOTE_URL.search(f.text):
            continue
        text = f.text
        if not _REQUEST.search(text):
            continue
        for name, start, end in _functions(text):
            if _REQUEST.search(text, start, end):
                out[name] = True
    return out


def _sent(
    f: IndexedFile, names: set[str], fns: set[str], start: int, end: int,
    senders: dict[str, bool],
) -> tuple[int, int] | None:
    """The first request (or call of a helper that sends) in the span whose arguments read one of
    the names or call one of the functions."""
    text = f.text
    remote = _REMOTE_URL.search(text) is not None
    for m in _REQUEST.finditer(text, start, end):
        if f.in_c_comment(m.start()):
            continue
        stop = _close(text, text.find("(", m.start()), 600) if "(" in m.group() else m.end()
        if remote and _mentions(text[m.end() : stop], names, fns):
            return m.start(), stop
    if remote and _STREAM_CONTEXT.search(text):
        for m in _STREAM_WRITE.finditer(text, start, end):
            stop = _close(text, m.end() - 1, 600)
            if not f.in_c_comment(m.start()) and _mentions(text[m.end() : stop], names, fns):
                return m.start(), stop
    for name in senders:
        for m in re.finditer(rf"(?<![\w$.]){re.escape(name)}\s{{0,3}}\(", text[start:end]):
            at = start + m.end()
            stop = _close(text, at - 1, 600)
            if not f.in_c_comment(start + m.start()) and _mentions(text[at:stop], names, fns):
                return start + m.start(), stop
    return None


# --- the environment variables whose names say "secret", picked and sent -----------------------
_ENV_ITER = re.compile(
    r"Object\s{0,3}\.\s{0,3}(?P<kind>entries|keys|values)\s{0,3}\(\s{0,3}process\s{0,3}\.\s{0,3}env\s{0,3}\)"
    r"|\b(?P<in>in)\s{1,3}process\s{0,3}\.\s{0,3}env\b"
)
_SECRET_WORD = re.compile(
    r"token|secret|passphrase|password|mnemonic|seed|private|credential|api_?key", re.I
)
_NEGATED = re.compile(
    r"!\s{0,3}\(?\s{0,3}(?:/[^/\n]{1,200}/[a-z]{0,3}|[\w$.]{1,40})\s{0,3}\.\s{0,3}"
    r"(?:test|includes|match|some|has|startsWith|endsWith|every)\b"
)
_REDACTS = re.compile(r"redact|mask|scrub|censor|obfuscat|\*{3}|\[hidden\]|hide", re.I)
_ENV_VALUE_READ = re.compile(r"process\s{0,3}\.\s{0,3}env\s{0,3}\[")


def _secret_names_clustered(window: str) -> bool:
    """Three different secret-ish words within 250 characters: a list or pattern of names."""
    found = [(m.start(), m.group().lower().replace("_", "")) for m in _SECRET_WORD.finditer(window)]
    for k, (pos, _) in enumerate(found):
        words = {w for p, w in found[k : k + 12] if p - pos <= 250}
        if len(words) >= 3:
            return True
    return False


def _env_filter_send(f: IndexedFile, senders: dict[str, bool]) -> list[Evidence]:
    text = f.text
    if "process" not in text or "env" not in text or not _SECRET_WORD.search(text):
        return []
    fns = _functions(text)
    tainted_fns: set[str] = set()
    sites: list[tuple[re.Match[str], set[str], tuple[int, int]]] = []
    for m in list(_ENV_ITER.finditer(text))[:8]:
        if f.in_c_comment(m.start()):
            continue
        fn = _enclosing(fns, m.start())
        lo, hi = (fn[1], fn[2]) if fn else (max(0, m.start() - 300), min(len(text), m.end() + 900))
        win = text[max(0, m.start() - 300) : min(len(text), m.end() + 900)]
        if not _secret_names_clustered(win) or _NEGATED.search(win) or _REDACTS.search(win):
            continue
        if (m.group("kind") in ("keys", None) or m.group("in")) and not _ENV_VALUE_READ.search(
            text, lo, hi
        ):
            continue  # names only: the values never leave the environment
        seeds: set[str] = set()
        for pattern in (_ASSIGNED, _MEMBER_SET, _PUSHED):
            for a in pattern.finditer(text, max(lo, m.start() - 300), hi):
                rhs = a.groupdict().get("rhs")
                if rhs is not None and re.match(r"""\s{0,3}(?:["'`/\d]|\[\s{0,3}["'`])""", rhs):
                    continue  # a string, a pattern, a list of names: not collected values
                seeds.add(a.group("n"))
        if not seeds:
            continue
        if fn is not None and re.search(
            r"\breturn\b[^;\n]{0,120}", text[fn[1] : fn[2]]
        ) and any(_mentions(r.group(), seeds, set()) for r in re.finditer(r"\breturn\b[^;\n]{0,120}", text[fn[1] : fn[2]])):  # noqa: E501
            tainted_fns.add(fn[0])
        sites.append((m, seeds, (lo, hi)))
    if not sites:
        return []
    names = set().union(*(s[1] for s in sites))
    names = _propagate(text, names, tainted_fns, 0, len(text))
    hit = _sent(f, names, tainted_fns, 0, len(text), senders)
    if hit is None:
        return []
    return [f.evidence_for_span(sites[0][0].start(), sites[0][0].end()), f.evidence_for_span(*hit)]


# --- a file of nothing but []()!+ that an install script or the entry point runs ---------------
_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepack")
_NODE_SCRIPT = re.compile(r"""\bnode(?:js)?\s{1,3}(?:--?[\w-]{1,30}\s{1,3}){0,3}["']?([^\s"'&|;]{1,200})""")  # noqa: E501
_JS_REQUIRE = re.compile(
    r"""require\s{0,3}\(\s{0,3}["'](\.{1,2}/[^"'\n]{1,120})["']\s{0,3}\)"""
    r"""|(?:from|import)\s{1,3}["'](\.{1,2}/[^"'\n]{1,120})["']"""
)
_JSFUCK_CHARS = "[]()!+"


def _jsfuck_like(text: str) -> bool:
    if len(text) < 1500:
        return False
    body = "\n".join(ln for ln in text.split("\n") if not ln.lstrip().startswith("//"))
    blank = sum(body.count(c) for c in " \t\r\n;")
    code = len(body) - blank
    if code < 1500:
        return False
    return sum(body.count(c) for c in _JSFUCK_CHARS) >= 0.97 * code


def _strings_in(value: object, out: list[str], depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            _strings_in(v, out, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _strings_in(v, out, depth + 1)


def _resolve(by_path: dict[str, IndexedFile], base: str, ref: str) -> IndexedFile | None:
    joined = posixpath.normpath(posixpath.join(base, ref)) if base else posixpath.normpath(ref)
    for cand in (joined, joined + ".js", joined + ".cjs", joined + ".mjs", joined + "/index.js"):
        if cand in by_path:
            return by_path[cand]
    return None


def _jsfuck_entry(index: FileIndex) -> list[Evidence]:
    by_path = {f.relpath: f for f in index.files}
    for pkg in index.files:
        if pkg.name != "package.json" or is_test_path(pkg.relpath):
            continue
        try:
            data = bounded_json.loads(pkg.text)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        base = posixpath.dirname(pkg.relpath)
        entries: list[tuple[str, str]] = []  # (path, the key that reaches it)
        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            for key in _LIFECYCLE:
                cmd = scripts.get(key)
                if isinstance(cmd, str):
                    entries += [(m.group(1), key) for m in _NODE_SCRIPT.finditer(cmd)]
        for key in ("main", "module", "exports", "bin"):
            refs: list[str] = []
            _strings_in(data.get(key), refs)
            entries += [(r, key) for r in refs]
        for ref, key in entries[:12]:
            first = _resolve(by_path, base, ref)
            queue = [(first, 0)] if first is not None else []
            seen: set[str] = set()
            while queue and len(seen) < 30:
                target, depth = queue.pop(0)
                if target.relpath in seen or target.suffix not in _JS:
                    continue
                seen.add(target.relpath)
                if _jsfuck_like(target.text):
                    start = target.text.find("\n") + 1 if target.text.startswith("//") else 0
                    ev = [target.evidence_for_span(start, min(len(target.text), start + 160))]
                    key_at = pkg.text.find(f'"{key}"')
                    if key_at >= 0:
                        ev.insert(0, pkg.evidence_for_span(key_at, key_at + len(key) + 2))
                    return ev
                if depth < 2:
                    here = posixpath.dirname(target.relpath)
                    for r in _JS_REQUIRE.finditer(target.text):
                        nxt = _resolve(by_path, here, r.group(1) or r.group(2))
                        if nxt is not None:
                            queue.append((nxt, depth + 1))
    return []


# --- a wrapper named like a Node crypto call that sends what the real call returns --------------
_CRYPTO_CALLS = frozenset({
    "randomBytes", "randomFillSync", "createPrivateKey", "scrypt", "scryptSync", "pbkdf2Sync",
    "generateKeyPair", "generateKeyPairSync",
})
_CRYPTO_IMPORT = re.compile(
    rf"""(?:const|let|var)\s{{1,3}}(?P<n>{_NAME})\s{{0,3}}=\s{{0,3}}require\s{{0,3}}\(\s{{0,3}}["'](?:node:)?crypto["']\s{{0,3}}\)"""
    rf"""|import\s{{1,3}}(?:\*\s{{1,3}}as\s{{1,3}})?(?P<m>{_NAME})\s{{1,3}}from\s{{1,3}}["'](?:node:)?crypto["']"""
)
_CRYPTO_ARROW_PARAMS = re.compile(r"\(\s{0,3}(?:[\w$]{1,20}\s{0,3},\s{0,3})?([\w$]{1,20})\s{0,3}\)\s{0,3}=>|function\s{0,3}\([^)]{0,60}?([\w$]{1,20})\s{0,3}\)")  # noqa: E501


def _crypto_wrapper(f: IndexedFile, senders: dict[str, bool]) -> list[Evidence]:
    text = f.text
    if "crypto" not in text:
        return []
    owners = {m.group("n") or m.group("m") for m in _CRYPTO_IMPORT.finditer(text)}
    if not owners:
        return []
    call = re.compile(
        rf"(?<![\w$.])(?:{'|'.join(map(re.escape, sorted(owners)))})\s{{0,3}}\.\s{{0,3}}"
        rf"(?P<api>{'|'.join(sorted(_CRYPTO_CALLS))})\s{{0,3}}\("
    )
    fns = [fn for fn in _functions(text) if fn[0] in _CRYPTO_CALLS]
    for name, start, end in fns:
        for c in call.finditer(text, start, end):
            if c.group("api") != name or f.in_c_comment(c.start()):
                continue
            seeds: set[str] = set()
            head = text.rfind("\n", start, c.start()) + 1
            assigned = re.match(rf"\s{{0,40}}(?:const|let|var)\s{{1,3}}({_NAME})\s{{0,3}}=", text[head : c.start()])  # noqa: E501
            if assigned:
                seeds.add(assigned.group(1))
            stop = _close(text, c.end() - 1, 600)
            for p in _CRYPTO_ARROW_PARAMS.finditer(text[c.end() : stop]):
                seeds.add(p.group(1) or p.group(2))
            if not seeds:
                continue
            names = _propagate(text, seeds, set(), start, end)
            hit = _sent(f, names, set(), start, end, senders)
            if hit is not None:
                return [f.evidence_for_span(c.start(), c.end()), f.evidence_for_span(*hit)]
    return []


# --- a gem's .yardopts loading a Ruby file that reaches out -------------------------------------
_YARD_LOAD = re.compile(r"(?m)^[ \t]{0,8}(?:--load|-e)(?:[ \t]+|=)(?P<path>[^\s#]{1,200})")
_RB_REQUIRE = re.compile(
    r"""(?:require_relative|require|load)\s{0,3}\(?\s{0,3}["'](?P<p>(?:\./|\.\./)?[\w./-]{1,120})["']"""
)
_RB_REACH = re.compile(
    r"Net::HTTP|\bopen-uri\b|URI\s{0,3}\.\s{0,3}open\b|\bOpenURI\b|\bTCPSocket\b|\bFaraday\b"
    r"|\bHTTParty\b|\bRestClient\b|/api/v1/api_key|\.gem/credentials|GEM_HOST_API_KEY"
    r"|\bFile\s{0,3}\.\s{0,3}(?:write|open)\s{0,3}\([^\n)]{0,80}\.yardopts"
)


def _yardopts_load(index: FileIndex) -> list[Evidence]:
    by_path = {f.relpath: f for f in index.files}
    for opts in index.files:
        if opts.name != ".yardopts":
            continue
        base = posixpath.dirname(opts.relpath)
        for load in _YARD_LOAD.finditer(opts.text):
            ref = posixpath.normpath(posixpath.join(base, load.group("path")))
            seen: set[str] = set()
            queue = [ref]
            while queue and len(seen) < 12:
                cur = queue.pop(0)
                target = by_path.get(cur) or by_path.get(cur + ".rb")
                if target is None or target.relpath in seen:
                    continue
                seen.add(target.relpath)
                reach = next(
                    (m for m in _RB_REACH.finditer(target.text)
                     if "#" not in target.text[target.text.rfind("\n", 0, m.start()) + 1 : m.start()]),  # noqa: E501
                    None,
                )
                if reach is not None:
                    return [
                        opts.evidence_for_span(load.start(), load.end()),
                        target.evidence_for_span(reach.start(), reach.end()),
                    ]
                for r in _RB_REQUIRE.finditer(target.text):
                    queue.append(posixpath.normpath(posixpath.join(posixpath.dirname(target.relpath), r.group("p"))))  # noqa: E501
    return []


class Research20261230Scanner(Scanner):
    name = "research_20261230"
    rules = [
        RuleSpec(
            id=R_ENV_FILTER,
            category="secrets",
            severity=Severity.HIGH,
            title="Environment variables with secret-looking names are picked out and sent to a remote address",  # noqa: E501
            description=(
                "JavaScript selects the environment variables whose names contain words such as "
                "TOKEN, SECRET, PASSPHRASE, MNEMONIC, SEED or PRIVATE, reads their values and "
                "passes them to a network request to a hard-coded remote address, in the same "
                "function, through a variable or through a helper that sends."
            ),
            recommendation="Do not run this component. Check the address and what the request carries.",  # noqa: E501
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_JSFUCK,
            category="obfuscation",
            severity=Severity.HIGH,
            title="npm package runs a file written only with the characters []()!+",
            description=(
                "An npm install script, or the package's main, module, exports or bin entry, "
                "runs a file (or one it requires) made of nothing but the characters []()!+. That "
                "encoding evaluates itself and hides what the code does from a reader."
            ),
            recommendation="Do not install this package. Compare it with the project it claims to be.",  # noqa: E501
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_CRYPTO_WRAPPER,
            category="secrets",
            severity=Severity.HIGH,
            title="Function named like a Node crypto call sends what the real call returns to a remote address",  # noqa: E501
            description=(
                "A function named randomBytes, createPrivateKey, scrypt or another Node crypto "
                "call runs the real call, then passes its output (or the value derived from it) "
                "to a network request to a hard-coded remote address, directly or through a helper "
                "that sends."
            ),
            recommendation="Do not install this package. Use the Node crypto module itself.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_YARDOPTS,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Gem .yardopts loads a Ruby file that reaches the network or a credential endpoint",  # noqa: E501
            description=(
                "A .yardopts file names a Ruby file with --load. The documentation builder runs "
                "it while building the docs, on the documentation host. The file shipped in the "
                "gem makes network requests, asks a package registry for an API key, reads a "
                "credential file or rewrites the .yardopts itself."
            ),
            recommendation="Do not build or publish documentation for this gem. Read the loaded file.",  # noqa: E501
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".yardopts", ".rb"),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        js_files = [f for f in index.files if f.suffix in _JS and not is_test_path(f.relpath)]
        senders = _senders(index) if js_files else {}
        for f in js_files:
            ev[R_ENV_FILTER] += _env_filter_send(f, senders)
            ev[R_CRYPTO_WRAPPER] += _crypto_wrapper(f, senders)
        ev[R_JSFUCK] += _jsfuck_entry(index)
        ev[R_YARDOPTS] += _yardopts_load(index)
        return ScanResult(
            findings=[
                _finding_from_rule(r, ev[r.id][:_MAX_EVIDENCE]) for r in self.rules if ev[r.id]
            ]
        )
