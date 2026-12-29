"""What a machine may tell about its installed components: the inventory without private data.

``inventory --json`` is for the person at the machine. It holds full paths (with the user's name
in them), project folders, config files and scan errors. A snapshot is for someone else, such as a
company's IT team, so it is built the other way round: every field is written here by name, and
what is not written here does not leave. Never pass an inventory item or a report through.

What stays out on purpose: paths outside the component, project names, commands and environments of
MCP servers, addresses beyond a host name, error texts, secrets in any form (a redacted one keeps
its first characters). A code line is left out when it holds a secret one of the rules knows, an
address with a login or a long key; a plain password in a command cannot be told from other text.
That is why ``inventory --send`` leaves out all code lines.

Pure library: nothing is sent here.
"""

from __future__ import annotations

import functools
import hashlib
import os
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from skilltotal import ENGINE_VERSION, RULESET_VERSION
from skilltotal.file_index import is_link
from skilltotal.sbom import purl_from_source

SNAPSHOT_FORMAT = "skilltotal-machine-snapshot"
SNAPSHOT_VERSION = 1

MAX_COMPONENTS = 5000
MAX_FINDINGS = 50        # per component
MAX_EVIDENCE = 3         # per finding
MAX_TEXT = 200           # characters of a name, a path or a code line
MAX_HASHED_FILES = 20_000
MAX_HASHED_BYTES = 256 * 1024 * 1024

_LOCAL_SCOPE = re.compile(r"^(Claude Code \(local)(?::.*)\)$", re.DOTALL)
_PURL = re.compile(r"pkg:(?:npm|pypi)/[\w.@%/+~-]+")
_HOST = re.compile(r"(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?|[0-9a-f:]+", re.IGNORECASE)
_ABSOLUTE = re.compile(r"^(?:[A-Za-z]:|[\\/~])")
_SEPARATORS = re.compile(r"[\\/]+")
# A credential in an address, and one unbroken run of letters and digits as long as a key.
_USERINFO = re.compile(r"://[^\s/@]+@")
_LONG_TOKEN = re.compile(r"(?=[\w+/=-]*\d)(?=[\w+/=-]*[A-Za-z])[\w+/=-]{32,}")
_HOME_FOLDER = re.compile(r"(?i)(?:[a-z]:)?[\\/]+(?:users|home)[\\/]+[^\\/\s\"'`:;,)]+")
# Not part of a component's content: Python writes its cache when the component runs, so two
# machines with the same release would differ. The scan reads the cache itself.
_NOT_CONTENT = {".git", "__pycache__"}
_UNSTORABLE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\ud800-\udfff]")


def build_snapshot(items: list[dict[str, Any]], reports: dict[int, dict[str, Any]],
                   *, code_lines: bool = True) -> dict[str, Any]:
    """The snapshot of an inventory. ``reports`` holds the scan report of ``items[i]`` under
    ``i``; ``code_lines=False`` leaves the evidence's code lines out. When there are too many
    components the last ones are missing, so they are in the order of :func:`_by_risk`."""
    hashed = functools.cache(content_sha256)  # many servers may name one folder
    components = [_component(items[i], reports.get(i), code_lines, hashed)
                  for i in _by_risk(items, reports)[:MAX_COMPONENTS]]
    return {
        "format": SNAPSHOT_FORMAT,
        "version": SNAPSHOT_VERSION,
        "engine_version": ENGINE_VERSION,
        "ruleset_version": RULESET_VERSION,
        "components_total": len(items),
        "components": components,
    }


def _by_risk(items: list[dict[str, Any]], reports: dict[int, dict[str, Any]]) -> list[int]:
    """The places of ``items``, those that need attention first, the worst before the others.
    Among equals the first server of every config file comes before the second of any: one file
    with very many servers cannot push out the rest."""
    seen: Counter[tuple] = Counter()
    order = []
    for i, item in enumerate(items):
        risk = _attention(item, reports.get(i) or {})
        # A skill, a plugin or an extension is a folder of its own.
        source = (risk, item.get("config"), -1 if item.get("kind") == "mcp_server" else i)
        order.append((risk, seen[source]))
        seen[source] += 1
    return sorted(range(len(items)), key=order.__getitem__)


def _attention(item: dict[str, Any], report: dict[str, Any]) -> int:
    """0 for a malicious component, 4 for one that `inventory` does not flag."""
    if _malicious(item, report):
        return 0
    level = report.get("risk_level")
    if level in ("critical", "high"):
        return 1 if level == "critical" else 2
    return 3 if item.get("guard") == "block" or item.get("risky") or item.get("drift") else 4


def _malicious(item: dict[str, Any], report: dict[str, Any]) -> bool:
    verdict = report.get("verdict") or {}
    return bool(verdict.get("has_malicious_indicators") or item.get("known_malware"))


def _component(item: dict[str, Any], report: dict[str, Any] | None,
               code_lines: bool, hashed: Callable[[Path], str | None]) -> dict[str, Any]:
    source = item.get("source")
    report = report or {}
    verdict = report.get("verdict") or {}
    findings = [f for f in report.get("findings") or [] if f.get("threat_class") != "capability"]
    secret_lines = _secret_lines(report)
    return {
        "agent": _agent(str(item.get("host") or "")),
        "kind": _text(item.get("kind")),
        "name": _name(item.get("name")),
        "version": _name(item.get("version")),
        "package": _package(source),
        "origin": _origin(item),
        "remote_host": _host(item.get("remote_host")),
        "content_sha256": _content(source, report, hashed),
        "status": _status(item, report),
        "risk_level": report.get("risk_level"),
        "malicious": _malicious(item, report),
        "known_malware": [_text(i) for i in item.get("known_malware") or []][:MAX_FINDINGS],
        "decision": item.get("guard"),
        "risky_launch": bool(item.get("risky")),
        "secret_in_config": bool(item.get("secrets")),
        "capabilities": sorted(k for k, v in (report.get("capabilities") or {}).items() if v),
        "not_analyzed": [_text(part.get("reason")) for part in verdict.get("not_analyzed") or []
                         if isinstance(part, dict)][:MAX_FINDINGS],
        "findings_total": len(findings),
        "findings": [_finding(f, secret_lines, code_lines) for f in findings[:MAX_FINDINGS]],
    }


def _finding(finding: dict[str, Any], secret_lines: set[tuple[str, int]],
             code_lines: bool) -> dict[str, Any]:
    evidence = []
    for ev in (finding.get("evidence") or [])[:MAX_EVIDENCE]:
        lines = range(ev["line_start"], ev["line_end"] + 1)
        private = _is_secret(finding) or any((ev["file"], n) in secret_lines for n in lines)
        entry: dict[str, Any] = {"file": _relative(ev["file"]), "line": ev["line_start"]}
        if code_lines:
            entry["code"] = None if private else _code(ev["snippet"])
        evidence.append(entry)
    return {"rule": finding["id"], "severity": finding["severity"],
            "class": finding["threat_class"], "evidence": evidence}


def _is_secret(finding: dict[str, Any]) -> bool:
    return finding.get("threat_class") == "exposure" or "SECRET" in str(finding.get("id"))


def _secret_lines(report: dict[str, Any]) -> set[tuple[str, int]]:
    """The lines a secret was found on. Another rule's evidence for the same line is the raw
    line: only the secret rule's own evidence is redacted."""
    found = set()
    for finding in report.get("findings") or []:
        if _is_secret(finding):
            for ev in finding.get("evidence") or []:
                found.update((ev["file"], n) for n in range(ev["line_start"], ev["line_end"] + 1))
    for note in report.get("needs_review") or []:
        if "secret" in str(note.get("category")).lower() and note.get("file") and note.get("line"):
            found.add((note["file"], note["line"]))
    return found


def _code(snippet: str) -> str | None:
    if _USERINFO.search(snippet) or _LONG_TOKEN.search(snippet):
        return None
    return _text(_HOME_FOLDER.sub("~", snippet))


def _text(value: object) -> str:
    """Control characters and lone surrogates are replaced: a server cannot store them, and a
    component named with one would keep its whole machine from reporting."""
    return "" if value is None else _UNSTORABLE.sub("\ufffd", str(value)[:MAX_TEXT])


def _name(value: object) -> str:
    """A name from a config anyone can write. One that is a path keeps its last part only."""
    text = "" if value is None else str(value)
    if _ABSOLUTE.match(text):
        parts = [p for p in _SEPARATORS.split(text) if p]
        text = parts[-1].lstrip("~") if len(parts) > 1 else ""
    return _text(text)


def _relative(file: str) -> str:
    return _name(file) if _ABSOLUTE.match(file) else _text(file.replace("\\", "/"))


def _agent(host: str) -> str:
    """The agent's name; a local-scope server's host also names the project folder."""
    match = _LOCAL_SCOPE.match(host)
    return f"{match.group(1)})" if match else _name(host)


def _package(source: object) -> str | None:
    purl = purl_from_source(source) if isinstance(source, str) else None
    return purl if purl and len(purl) <= MAX_TEXT and _PURL.fullmatch(purl) else None


def _host(value: object) -> str | None:
    return value.lower() if isinstance(value, str) and _HOST.fullmatch(value) else None


def _origin(item: dict[str, Any]) -> str:
    source = item.get("source")
    if item.get("this_tool"):
        return "skilltotal"
    if item.get("remote"):
        return "remote"
    if not source:
        return "unknown"
    if str(source).lower().startswith(("npm:", "pypi:")):
        return "registry"
    return "git" if "://" in source or str(source).startswith("git@") else "local"


def _status(item: dict[str, Any], report: dict[str, Any]) -> str:
    if report:
        partial = (report.get("verdict") or {}).get("not_analyzed")
        return "scanned_in_part" if partial else "scanned"
    return "scan_failed" if item.get("error") else "not_scanned"


def _content(source: object, report: dict[str, Any],
             hashed: Callable[[Path], str | None]) -> str | None:
    """What names the exact content: the scanned archive's hash, else the folder's."""
    archive = (report.get("component") or {}).get("artifact_sha256")
    if archive:
        return archive
    if not isinstance(source, str) or "://" in source or \
            source.lower().startswith(("npm:", "pypi:", "git@")):
        return None
    return hashed(Path(source))


def content_sha256(folder: Path) -> str | None:
    """One hash over the names and bytes of a folder's files; None when it cannot be read whole
    or is over the limits, never a hash of a part. Links are hashed as links, not followed."""
    if not folder.is_dir():
        return None
    files: list[tuple[str, Path]] = []
    failed: list[OSError] = []
    for root, dirs, names in os.walk(folder, onerror=failed.append):
        links = [d for d in dirs if is_link(Path(root, d))]
        dirs[:] = [d for d in dirs if d not in _NOT_CONTENT and d not in links]
        for name in names + links:
            path = Path(root, name)
            files.append((path.relative_to(folder).as_posix(), path))
        if len(files) > MAX_HASHED_FILES:
            return None
    if failed:
        return None
    total = hashlib.sha256()
    left = MAX_HASHED_BYTES
    try:
        for name, path in sorted(files):
            if is_link(path):
                mark, digest = b"link", hashlib.sha256(os.fsencode(os.readlink(path)))
            elif path.is_file():
                mark, digest = b"file", hashlib.sha256()
                with path.open("rb") as handle:
                    while chunk := handle.read(1 << 20):
                        left -= len(chunk)
                        if left < 0:
                            return None
                        digest.update(chunk)
            else:
                return None  # a device or a pipe
            total.update(b"\0".join((mark, os.fsencode(name), digest.digest())) + b"\n")
    except OSError:
        return None
    return total.hexdigest()
