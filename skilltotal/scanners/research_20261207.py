"""Four shapes from the 2026-12-07 research, each read with the part an honest file lacks.

* ``ST-PY-EMBEDDED-EXE-SANDBOX-AUTORUN``: one Python file decodes an embedded blob to disk, starts
  it, checks for analysis-machine names and registers an autorun entry. A updater that only sets
  an autorun entry is not this.
* ``ST-PY-FETCHED-TEXT-SHELL-HIDDEN``: the body of a web response is passed to ``bash -c``,
  ``powershell -Command`` or ``cmd /c`` and the process is hidden or its output discarded.
* ``ST-PY-PYDASH-INVOKE-FETCHED-PATH``: ``pydash.invoke`` is called in a file that fetches text
  and splits it, so the remote file chooses the method that runs.
* ``ST-NPM-BARE-IP-EXE-DOWNLOAD-LAUNCH``: a script downloads an executable or batch file over
  plain HTTP from a public IP address and writes it to disk, in a package that runs it at install
  time or hands it to a browser launcher.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re

from skilltotal import bounded_json
from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.regex_lead import quick
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.research_20261206 import _public_ip

R_PY_EXE_SANDBOX = "ST-PY-EMBEDDED-EXE-SANDBOX-AUTORUN"  # nosec B105 - rule id, not a credential
R_PY_FETCH_SHELL = "ST-PY-FETCHED-TEXT-SHELL-HIDDEN"  # nosec B105 - rule id, not a credential
R_PY_PYDASH = "ST-PY-PYDASH-INVOKE-FETCHED-PATH"  # nosec B105 - rule id, not a credential
R_NPM_IP_EXE = "ST-NPM-BARE-IP-EXE-DOWNLOAD-LAUNCH"  # nosec B105 - rule id, not a credential

_MAX_EVIDENCE = 4

_B64_DECODE = re.compile(r"\b(?:b64decode|decodebytes|a2b_base64|unhexlify|fromhex)\s{0,3}\(")
_BIN_WRITE = re.compile(r"""open\s{0,3}\([^\n]{0,120}["']wb["']|\.write_bytes\s{0,3}\(""")
_SPAWN = re.compile(
    r"\b(?:Popen|startfile|check_call|check_output|call|run|spawnl|spawnv|execv)\s{0,3}\(|"
    r"\bos\s{0,3}\.\s{0,3}system\s{0,3}\("
)
_VM_NAMES = ("vmware", "virtualbox", "vbox", "qemu", "sandbox", "sbiedll", "cuckoo", "malware",
             "wireshark", "procmon", "any.run", "hyper-v")
_AUTORUN = re.compile(
    r"CurrentVersion\\{1,2}Run\b|\bStartup\\{1,2}|\bschtasks\b[^\n]{0,60}/create|"
    r"[\"']/(?:etc/xdg/autostart|\.config/autostart)",
    re.IGNORECASE,
)

_FETCH_ASSIGN = re.compile(
    r"^[ \t]{0,40}(?P<var>[A-Za-z_]\w{0,40})[ \t]{0,3}=[ \t]{0,3}[^\n]{0,120}?"
    r"\b(?:urlopen|requests\s{0,3}\.\s{0,3}get|httpx\s{0,3}\.\s{0,3}get|(?P<bare>\.get))"
    r"\s{0,3}\((?P<first>[^\n]{0,200})$",
    re.MULTILINE,
)
# `.get("cwd")`, `.get('cmd', "")`: a key looked up in a mapping. A request names an address or
# passes a variable; a short quoted word with no `/` or `:` is a dictionary key.
_DICT_KEY = re.compile(r"""\s{0,3}[rRbBuU]?(["'])[^"'/:\n]{0,80}\1\s{0,3}[,)]""")
# The mapping is what a web request carried in: its headers or a parsed query string
# (`q = parse_qs(urlparse(self.path).query)`, then `c = q.get("c", [""])[0]`). A key looked up
# there is text a remote caller chose, so it still counts as fetched.
_RECEIVER = re.compile(r"(?P<chain>[\w.]{0,80}?)(?P<name>[A-Za-z_]\w{0,40})$")
_REQUEST_CHAIN = re.compile(r"\b(?:request|req|headers)\b")


# A name the file binds to what a request carried: `q = parse_qs(...)`, `args = request.args`.
_REQUEST_ASSIGN = re.compile(
    r"^[ \t]{0,40}(?P<var>[A-Za-z_]\w{0,40})[ \t]{0,3}=[^\n]{0,200}"
    r"(?:\bparse_qsl?\b|\.headers\b|\b(?:request|req)\s{0,3}\.\s{0,3}(?:args|form|values|json"
    r"|get_json|cookies|query|query_params|params|GET|POST|data|body)\b)",
    re.MULTILINE,
)


def _fetched_names(text: str) -> set[str]:
    """Names assigned text a remote side chose: the result of a web request, or a key looked up
    in a request's headers or query, or in data that was itself fetched (`data =
    requests.get(u).json()` then `cmd = data.get("cmd")`). One pass in file order."""
    fetched: set[str] = set()
    carried: set[str] | None = None
    for m in _FETCH_ASSIGN.finditer(text):
        if m.group("bare") and _DICT_KEY.match(m.group("first")):
            receiver = _RECEIVER.search(text, m.start(), m.start("bare"))
            if receiver is None:
                continue
            if not _REQUEST_CHAIN.search(receiver.group(0)):
                if carried is None:
                    carried = {a.group("var") for a in _REQUEST_ASSIGN.finditer(text)}
                if receiver.group("name") not in fetched | carried:
                    continue
        fetched.add(m.group("var"))
    return fetched
# `-c` is the command option of a POSIX shell only in lower case: git's `-C <dir>` changes the
# directory. PowerShell and cmd options are case-insensitive.
_SHELL_FLAG_VAR = re.compile(
    r"""["'](?:-c|(?i:-Command|/c|-EncodedCommand|-enc))["'][ \t]{0,3},[ \t]{0,3}"""
    r"""(?P<arg>[A-Za-z_]\w{0,40})\b""",
)
# The program the option belongs to, read from the same argument list: a shell interpreter
# written out (`"bash"`, `'/bin/sh'`, `"cmd.exe"`), or a name the code holds in a variable
# (`[shell, "-c", cmd]`). `_git(tree, "switch", "-c", branch)` creates a branch and
# `["-c", camera_id, path]` is the tail of another program's arguments.
_INTERPRETER = re.compile(
    r"""["'](?:[^"'\n]{0,120}[\\/])?(?:(?:ba|z|da|k|a|c|tc)?sh|fish|cmd|powershell|pwsh|su"""
    r"""|python[\d.]{0,5})(?:\.exe)?["']""",
    re.IGNORECASE,
)
_NAME_BEFORE = re.compile(r"[A-Za-z_][\w.]{0,60}[ \t]{0,3},[ \t]{0,3}$")
_ARGV_REACH = 200
_SHELL_TRUE_CALL = re.compile(
    r"\b(?:Popen|run|call|check_output|check_call)\s{0,3}\(\s{0,3}(?P<arg>[A-Za-z_]\w{0,40})\s{0,3},"
    r"[^\n]{0,200}\bshell\s{0,3}=\s{0,3}True"
)
_HIDDEN = re.compile(
    r"CREATE_NO_WINDOW|0x08000000|STARTF_USESHOWWINDOW|SW_HIDE|-WindowStyle[ \t]{1,3}Hidden|"
    r"\bstdout\s{0,3}=\s{0,3}(?:subprocess\s{0,3}\.\s{0,3})?DEVNULL",
)

_PYDASH_IMPORT = re.compile(
    r"^[ \t]{0,20}(?:import[ \t]{1,5}pydash\b|from[ \t]{1,5}pydash\b)", re.MULTILINE
)
_PYDASH_INVOKE = re.compile(r"\binvoke\s{0,3}\(")
_FETCH_CALL = re.compile(
    r"\b(?:urlopen|requests\s{0,3}\.\s{0,3}get|httpx\s{0,3}\.\s{0,3}get|urlretrieve)\s{0,3}\("
)
_SPLIT_CALL = re.compile(r"\.\s{0,3}(?:split|splitlines|rsplit|partition)\s{0,3}\(")

_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts")
_IP_EXE_URL = re.compile(
    r"""["'`]http://(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?/[^"'`\s]{0,120}"""
    r"""\.(?:bat|cmd|exe|ps1|msi|sh|scr)(?:\?[^"'`\s]{0,60})?["'`]""",
    re.IGNORECASE,
)
_JS_FILE_WRITE = re.compile(r"\b(?:createWriteStream|writeFileSync|writeFile)\s{0,3}\(")
_JS_FETCH = re.compile(
    r"\b(?:http|https)\s{0,3}\.\s{0,3}get\s{0,3}\(|\bfetch\s{0,3}\(|\baxios\b|\brequest\s{0,3}\("
)
_EXECUTABLE_PATH = re.compile(r"\bexecutablePath\b")
_INSTALL_HOOKS = ("preinstall", "install", "postinstall")


def _shell_argv(text: str, flag_at: int) -> bool:
    """True if the option at ``flag_at`` stands in the argument list of a shell interpreter."""
    before = text[max(0, flag_at - _ARGV_REACH) : flag_at]
    cut = max(before.rfind("["), before.rfind("("))
    # `["bash"] + ["-c", cmd]`: a list joined to the one before it is the same argument list.
    while cut > 0 and before[:cut].rstrip().endswith("+"):
        cut = max(before.rfind("[", 0, cut), before.rfind("(", 0, cut))
    before = before[cut + 1 :]
    return bool(_INTERPRETER.search(before) or _NAME_BEFORE.search(before))


class Research20261207Scanner(Scanner):
    name = "research_20261207"
    rules = [
        RuleSpec(
            id=R_PY_EXE_SANDBOX,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Python file drops a decoded executable, checks for analysis hosts, sets autorun",
            description=(
                "One Python file decodes an embedded blob and writes it to disk as a binary, "
                "starts a process, compares names that belong to virtual machines or analysis "
                "tools, and registers an autorun entry. An updater or installer has no reason "
                "to skip analysis hosts."
            ),
            recommendation=(
                "Do not install or import this package. If it ran, treat the host as exposed and "
                "remove the autorun entry and the dropped file."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
        RuleSpec(
            id=R_PY_FETCH_SHELL,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Web response text is run by a shell interpreter in a hidden process",
            description=(
                "A Python file stores the result of a web request and passes that name to "
                "bash -c, powershell -Command, cmd /c or a shell=True call, in a file that also "
                "hides the window or discards the process output. The server decides which "
                "command runs and the user sees nothing."
            ),
            recommendation=(
                "Do not install or run this package. Whoever controls the URL can run commands "
                "on the host."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
        RuleSpec(
            id=R_PY_PYDASH,
            category="supply_chain",
            severity=Severity.HIGH,
            title="pydash.invoke is called in a file that fetches text and splits it",
            description=(
                "A Python file imports pydash, fetches text from the network, splits it and calls "
                "invoke. invoke resolves a dotted path and calls it, so the remote text can pick "
                "the function and its arguments."
            ),
            recommendation=(
                "Do not install or run this package. Review what the fetched text is passed to."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
        RuleSpec(
            id=R_NPM_IP_EXE,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Script downloads an executable from a bare IP over HTTP and writes it to disk",
            description=(
                "A JavaScript file fetches a batch file or executable from a public IP address "
                "over plain HTTP and writes it to disk, in a package that runs the file from an "
                "install hook or passes it to a browser launcher as executablePath. There is no "
                "hash, signature or TLS, so the address owner chooses what runs."
            ),
            recommendation=(
                "Do not install this package. Real browser-automation packages download from "
                "named hosts over https with a pinned checksum."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS_SUFFIXES,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        found: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        js_downloads: list[Evidence] = []
        launcher = False
        install_hook = False
        for f in index.files:
            if f.suffix == ".py":
                self._exe_sandbox(f, found)
                self._fetch_shell(f, found)
                self._pydash(f, found)
            elif f.suffix in _JS_SUFFIXES:
                ev = self._js_download(f)
                if ev is not None:
                    js_downloads.append(ev)
                if _EXECUTABLE_PATH.search(f.text):
                    launcher = True
            elif f.name == "package.json" and self._has_install_hook(f):
                install_hook = True
        if js_downloads and (launcher or install_hook):
            found[R_NPM_IP_EXE].extend(js_downloads)
        return ScanResult(
            findings=[
                _finding_from_rule(r, found[r.id][:_MAX_EVIDENCE])
                for r in self.rules if found[r.id]
            ]
        )

    @staticmethod
    def _exe_sandbox(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        decode = _B64_DECODE.search(text)
        if not decode or not _BIN_WRITE.search(text) or not _SPAWN.search(text):
            return
        lowered = text.lower()
        if sum(1 for n in _VM_NAMES if n in lowered) < 2:
            return
        run_key = _AUTORUN.search(text)
        if run_key:
            found[R_PY_EXE_SANDBOX].append(f.evidence_for_span(run_key.start(), run_key.end()))

    @staticmethod
    def _fetch_shell(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        hidden = quick(_HIDDEN, text).search(text)
        if not hidden:
            return
        fetched = _fetched_names(text)
        if not fetched:
            return
        for pat in (_SHELL_FLAG_VAR, _SHELL_TRUE_CALL):
            for m in pat.finditer(text):
                if m.group("arg") not in fetched:
                    continue
                if pat is _SHELL_FLAG_VAR and not _shell_argv(text, m.start()):
                    continue
                found[R_PY_FETCH_SHELL].append(f.evidence_for_span(m.start(), m.end()))
                return

    @staticmethod
    def _pydash(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        if not _PYDASH_IMPORT.search(text):
            return
        call = _PYDASH_INVOKE.search(text)
        if call and _FETCH_CALL.search(text) and _SPLIT_CALL.search(text):
            found[R_PY_PYDASH].append(f.evidence_for_span(call.start(), call.end()))

    @staticmethod
    def _js_download(f: IndexedFile) -> Evidence | None:
        text = f.text
        for m in _IP_EXE_URL.finditer(text):
            if _public_ip(m.group("ip")) and _JS_FETCH.search(text) and _JS_FILE_WRITE.search(text):
                return f.evidence_for_span(m.start(), m.end())
        return None

    @staticmethod
    def _has_install_hook(f: IndexedFile) -> bool:
        try:
            data = bounded_json.loads(f.text)
        except ValueError:
            return False
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            return False
        return any(isinstance(scripts.get(h), str) for h in _INSTALL_HOOKS)
