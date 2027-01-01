"""What the company this machine joined allowed or blocked, for the install hook and ``guard``.

The server's answer is data and is read as data: a numbered list of decisions about components,
never a command. It is kept in the user's home folder, so the last list applies when the server
does not answer, and a list with a lower number than the stored one is not taken.

An allowed component passes where the hook would ask and ``guard`` would block on its risk. It never
lifts a malicious verdict: both look at that first. The file belongs to the user, so a program with
the user's rights can change it; what a machine cannot be trusted to enforce, the company's panel
shows.

Names and versions are compared as the company's server compares them. A block covers every spelling
of its release, because a registry installs the same files for all of them. An approval is for the
release as the rule writes it.

Pure library: no printing.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from skilltotal.collector import npm_package_spec, pypi_package_spec
from skilltotal.hook_scan import write_atomic
from skilltotal.machine import (
    Joined,
    MachineError,
    Send,
    _call,
    _why,
    http_send,
    load,
    rules_file,
)
from skilltotal.sbom import purl_from_source

FRESH_S = 600.0  # the server is asked again after this long
_WAIT_S = 5.0  # for the whole request: it does not hold an install up for longer
_FORMAT = "skilltotal-company-rules"
_MAX_ANSWER = 4 * 1024 * 1024
_MAX_RULES = 2000
_MAX_NUMBER = 2_000_000_000  # the server's own limit
_MAX_TEXT = 300  # of a field that names a component; the server allows 200, and 253 for a host
_TEXTS = ("package", "remote_host", "kind", "name", "version", "origin", "content_sha256")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]+")


@dataclass(frozen=True)
class Ruling:
    """What the rules say of one component. ``blocked`` is the company's reason, maybe empty."""

    blocked: str | None = None
    allowed: bool = False


@dataclass(frozen=True)
class Rules:
    number: int = -1
    # (name, form of the version) -> {local label: reason}
    exact: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)
    every: dict[str, str] = field(default_factory=dict)  # name -> reason
    some: dict[str, str] = field(default_factory=dict)  # the same, when one release is blocked
    allowed: set[tuple[str, str]] = field(default_factory=set)  # (name, version as written)
    hosts: dict[str, str] = field(default_factory=dict)  # a remote server's host -> reason
    # What is no package and on no host: (kind, name, origin) -> the reason for every version, and
    # -> {(version, hash of the files): (verdict, reason)}.
    every_local: dict[tuple, str] = field(default_factory=dict)
    local: dict[tuple, dict[tuple, tuple[str, str]]] = field(default_factory=dict)

    def blocks(self, source: str) -> str | None:
        """Why the company blocked this ``npm:``/``pypi:`` source, or None."""
        name, version = _named(source)
        if name in self.every:
            return self.every[name]
        form = _form(name, version)
        if form is None:
            return None
        labels = self.exact.get((name, form[0]), {})
        # pip may install 2.1+cpu for 2.1, so a release without a label is the same as any.
        same = [label for label in labels if label == form[1] or not label or not form[1]]
        return labels[same[0]] if same else None

    def may_block(self, source: str) -> str | None:
        """Why a release of this component is blocked, when the source does not say which release it
        is: for the caller that cannot find out. None for a source that names an exact one."""
        name, version = _named(source)
        return None if _form(name, version) else self.some.get(name)

    def may_differ(self, source: str) -> bool:
        """The source names no exact release, so another may install than the one checked."""
        return _form(*_named(source)) is None

    def allows(self, source: str) -> bool:
        """The company allowed this exact release."""
        return _named(source) in self.allowed and self.blocks(source) is None

    def blocks_host(self, host: str) -> str | None:
        return self.hosts.get(_host(host))

    def of_package(self, source: str, version: str, *, each_start: bool = False) -> Ruling:
        """For a package whose checked release is ``version``, "" when that is not known.
        ``each_start``: a launcher picks the release when it starts, so a source without an exact
        one may run another than the checked one."""
        is_open = self.may_differ(source)
        name = _named(source)[0]
        release = source
        if is_open and name and version:
            kind, _, plain = name.removeprefix("pkg:").partition("/")
            release = f"{kind}:{plain}{'==' if kind == 'pypi' else '@'}{version}"
        why = self.blocks(release)
        if why is None:
            why = self.may_block(source if each_start else release)
            if why is not None:
                why = f"this is about one of its releases, and which one runs is not known. {why}"
        return Ruling(why, self.allows(release) and not (each_start and is_open))

    def knows_local(self, kind: str, name: str, origin: str) -> bool:
        """Whether :meth:`of_local` can say anything of it: the hash takes time to make."""
        return (kind, name, origin) in self.every_local or (kind, name, origin) in self.local

    def of_local(self, kind: str, name: str, origin: str, version: str,
                 content: str | None) -> Ruling:
        """For a component that is no package and on no host. A decision is about its exact version
        and files, unless it is a block of every version."""
        family = (kind, name, origin)
        verdict, reason = self.local.get(family, {}).get((version, content), ("", ""))
        if verdict == "block":
            return Ruling(reason)
        if family in self.every_local:
            return Ruling(self.every_local[family])
        return Ruling(None, verdict == "allow" and content is not None)


def _host(host: str) -> str:
    """The name a connection goes to: ``EVIL.example.`` and a name in its own alphabet are the same
    address as ``evil.example`` and the ``xn--`` form."""
    host = unquote(host).strip().lower()
    if len(host) <= 4 * _MAX_TEXT:  # encoding takes longer the longer it is, and DNS has no such
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass  # no name DNS could hold: compared as it is written
    return host.rstrip(".")


def _named(source: str) -> tuple[str, str]:
    """``_release`` of a source; the page of a package in its registry is that package. Two empty
    texts for what is no package."""
    purl = purl_from_source(source)
    if purl is None and "://" in source:
        for kind, spec in (("npm", npm_package_spec), ("pypi", pypi_package_spec)):
            name, version = spec(source)
            if name:
                purl = f"pkg:{kind}/{name}" + (f"@{version}" if version else "")
    return _release(purl or "")


def names_package(source: str) -> bool:
    """Whether the rules can say anything of this source of a ``guard``."""
    return bool(_named(source)[0])


def _release(purl: str) -> tuple[str, str]:
    """The name, in one spelling for those a registry treats as one, and the version as written.
    As the server does it: npm and PyPI take capitals for small letters, and PyPI takes -, _ and .
    for one another."""
    purl = unquote(purl)
    name, _, version = purl.rpartition("@") if "@" in purl.rsplit("/", 1)[-1] else (purl, "", "")
    name = name.lower()
    if name.startswith("pkg:pypi/"):
        name = re.sub(r"[-_.]+", "-", name)
    return name, version


# --- Versions, as the server compares them --------------------------------------------------------

_NPM_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
_PYPI_VERSION = re.compile(r"[0-9A-Za-z.!_-]{1,64}")
_LABEL = re.compile(r"[0-9A-Za-z.+!_-]*")
_WORDS = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc", "rev": "post",
          "r": "post"}
# PyPI reads 1.0-1 as 1.0.post1, also after a pre-release and before a .dev part.
_POST = re.compile(r"^((?:[-_.]?(?:alpha|a|beta|b|preview|pre|rc|c)[-_.]?[0-9]+)?)-([0-9]+)"
                   r"(?=$|[-_.]?dev)")


def _form(name: str, version: str) -> tuple[str, str] | None:
    """What all spellings of one release share, and its local label; None when the version is not
    that of one release: none at all, a tag, a range."""
    if len(version) > 1000:  # no registry has one, and the patterns below take longer with it
        return None
    if not name.startswith("pkg:pypi/"):  # npm publishes v1.0.0 and 1.0.0+build as 1.0.0
        version = re.sub(r"^v(?=[0-9])", "", version).split("+")[0]
        return (version, "") if _NPM_VERSION.fullmatch(version) else None
    public, _, label = version.partition("+")
    # Zeros that change nothing go before the length is looked at: pip takes any number of them.
    public = re.sub(r"(?<![0-9])0+(?=[0-9])", "", public)
    public = re.sub(r"(?:\.0)+(?!\.?[0-9])", ".0", public)
    if not (_PYPI_VERSION.fullmatch(public) and _LABEL.fullmatch(label)):
        return None
    form = _version_form(public.lower())
    parts = re.split(r"[-_.]", label.lower())
    label = ".".join(part.lstrip("0") or "0" if part.isdigit() else part for part in parts)
    return (form, label) if form else None


def _version_form(version: str) -> str:
    """One text for 1.0, v1.0.0 and 1!1.0: an epoch is left out, as on the server, where one release
    too many under a block does no harm. "" when it is not one version."""
    version = re.sub(r"^[0-9]+!", "", re.sub(r"^v(?=[0-9])", "", version))
    found = re.fullmatch(r"([0-9]+(?:\.[0-9]+)*)([0-9a-z_.!-]*)", version)
    if not found or re.search(r"\.x(?:\.|$)", version):
        return ""
    numbers = [n.lstrip("0") or "0" for n in found[1].split(".")]
    while len(numbers) > 1 and numbers[-1] == "0":
        numbers.pop()
    rest = _POST.sub(r"\1.post\2", found[2])
    words = [_WORDS.get(w, w.lstrip("0") or "0") for w in re.findall(r"[a-z]+|[0-9]+", rest)]
    if words and words[-1] in ("a", "b", "rc", "post", "dev"):
        words.append("0")
    return "-".join([".".join(numbers), *words])


# --- The list -------------------------------------------------------------------------------------


def _checked(document: Any) -> dict[str, Any]:
    """The list with what is read of it and nothing else; ValueError when it is not one."""
    if not isinstance(document, dict) or document.get("format") != _FORMAT \
            or document.get("version") != 1:
        raise ValueError("not a list of company rules")
    number, listed = document.get("number"), document.get("rules")
    if type(number) is not int or not 0 <= number <= _MAX_NUMBER \
            or not isinstance(listed, list) or len(listed) > _MAX_RULES:
        raise ValueError("not a list of company rules")
    return {"format": _FORMAT, "version": 1, "number": number,
            "rules": [_checked_rule(rule) for rule in listed]}


def _checked_rule(rule: Any) -> dict[str, Any]:
    if not isinstance(rule, dict) or rule.get("verdict") not in ("allow", "block"):
        raise ValueError("not a company rule")
    texts = {key: rule.get(key) or "" for key in (*_TEXTS, "reason")}
    reason = texts.pop("reason")
    if not isinstance(reason, str) or any(
            not isinstance(text, str) or len(text) > _MAX_TEXT for text in texts.values()):
        raise ValueError("not a company rule")
    if texts["package"] and not re.match(r"pkg:(?:npm|pypi)/.", texts["package"]):
        raise ValueError("not a company rule")
    return {"verdict": rule["verdict"], "every_version": rule.get("every_version") is True,
            "reason": " ".join(_CONTROL.sub(" ", reason).split())[:200], **texts}


def parse(document: Any) -> Rules:
    """The rules in a server's answer or in the stored file; ValueError when it is neither."""
    checked = _checked(document)
    rules = Rules(checked["number"])
    for rule in checked["rules"]:
        block, reason = rule["verdict"] == "block", rule["reason"]
        every = block and rule["every_version"]
        if rule["package"]:
            name, version = _release(rule["package"])
            form = _form(name, version)
            if not block:
                if form:
                    rules.allowed.add((name, version))
            elif every or form is None:
                # A server started as `npx foo` or `npx foo@latest` is reported without a release,
                # so a block of it can only mean the component.
                rules.every[name] = reason
            else:
                rules.exact.setdefault((name, form[0]), {})[form[1]] = reason
                rules.some[name] = reason
        elif host := _host(rule["remote_host"]):
            if block:
                rules.hosts[host] = reason
        elif rule["name"]:
            family = (rule["kind"], rule["name"], rule["origin"])
            if every:
                rules.every_local[family] = reason
                continue
            decided = rules.local.setdefault(family, {})
            which = (rule["version"], rule["content_sha256"] or None)
            if block or which not in decided:  # of two, a block wins
                decided[which] = (rule["verdict"], reason)
    return rules


def request(home: Path, source: str, reason: str, send: Send = http_send) -> str:
    """Ask the company to allow one exact release; the name it was asked under."""
    joined = load(home)
    if joined is None:
        raise MachineError("this machine has not joined a company")
    name, version = _named(source)
    purl = f"{name.replace('@', '%40')}@{version}"
    if _form(name, version) is None or len(purl) > 200:
        raise MachineError("name one exact release, such as npm:left-pad@1.3.0 or "
                           "pypi:requests==2.32.0")
    reason = " ".join(_CONTROL.sub(" ", reason).split())[:200]
    if not reason:
        raise MachineError("say what it is needed for")
    status, answer = _call(send, "POST", f"{joined.server}/machines/requests",
                           json.dumps({"package": purl, "reason": reason}).encode(),
                           {"Authorization": f"Bearer {joined.key}"})
    if status != 204:
        raise MachineError(f"the server did not take the request: {_why(status, answer)}")
    return purl


def _stored(home: Path, joined: Joined) -> tuple[Rules, float] | None:
    """The kept list and when it was fetched; None for one that came under another key."""
    try:
        kept = json.loads(rules_file(home).read_text(encoding="utf-8"))
        if kept["joined"] != joined.mark:
            return None
        return parse(kept["answer"]), float(kept["fetched_at"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
        return None


def _ask(method: str, url: str, body: bytes | None, headers: dict[str, str]) -> tuple[int, bytes]:
    status, raw = http_send(method, url, body, headers, _WAIT_S, _MAX_ANSWER + 1)
    if len(raw) > _MAX_ANSWER:
        raise MachineError("the server's answer is too large for a list of company rules")
    return status, raw


def fetch(home: Path, joined: Joined, send: Send = _ask) -> Rules:
    """Ask the server and keep its answer. MachineError when there is no usable, newer one."""
    status, answer = _call(send, "GET", f"{joined.server}/machines/rules", None,
                           {"Authorization": f"Bearer {joined.key}"})
    if status == 401:
        raise MachineError("the server no longer knows this machine (status 401); if it left the "
                           "company, run `skilltotal machine leave`")
    if status != 200:
        raise MachineError(f"the server did not send the company's rules (status {status})")
    try:
        rules = parse(answer)
    except ValueError as exc:
        raise MachineError("the server's answer is not a list of company rules") from exc
    kept = _stored(home, joined)
    if kept and rules.number < kept[0].number:
        raise MachineError("the server sent an older list of company rules than the stored one")
    try:
        write_atomic(rules_file(home), json.dumps({
            "joined": joined.mark, "fetched_at": time.time(), "answer": _checked(answer)}))
    except OSError:
        pass  # it holds all the same, and the next command asks again
    return rules


def current(home: Path | None, send: Send = _ask) -> tuple[Rules | None, str]:
    """The rules that hold now and, when they could not be had or brought up to date, a line for
    the person. ``(None, "")`` on a machine that joined no company."""
    if home is None:
        return None, ""
    try:
        joined = load(home)
    except MachineError as exc:
        return None, f"Company rules not applied: {exc}."
    if joined is None:
        return None, ""
    kept = _stored(home, joined)
    if kept and 0 <= time.time() - kept[1] < FRESH_S:
        return kept[0], ""
    try:
        return fetch(home, joined, send), ""
    except Exception as exc:  # noqa: BLE001 - whatever failed here, the install is still scanned
        why = _CONTROL.sub(" ", str(exc)) if isinstance(exc, MachineError) \
            else "the server's answer could not be read"
        if kept:
            return kept[0], f"Using the company rules stored earlier: {why}."
        return None, f"Company rules not applied: {why}."
