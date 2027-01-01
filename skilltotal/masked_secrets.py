"""Addresses as SkillTotal prints and stores them: a secret in one is overwritten with ``…``.

Nothing is ever left out, moved or shortened but the secret's own characters. A person decides by
the host they read, and programs disagree about where the host is in an odd address: whatever any
of them could take for it stays on the screen. An address that is not plain is shown as written.
"""

from __future__ import annotations

import re

MARK = "…"

# `://name:PASSWORD@`, up to the first `@` after the first colon. A slash, a bracket or a backslash
# in it, encoded ones included, can end the host: then it is no password. Quotes and spaces end an
# address in a text. Neither part can hold a `/`, so a text of many `://` takes linear time.
_STOP = r"/?#\\\s\"'<>|`"
_LOGIN = re.compile(rf"(?<=://)([^:{_STOP}\[\]]*):([^@{_STOP}\[\]]+)@")
_ENDS_HOST = re.compile(r"%(?:2f|5b)", re.IGNORECASE)

_WORD = re.compile(r"""[^\s"'<>|`]+""")
_SECRET_PARAMETERS = frozenset({
    "token", "access_token", "private_token", "key", "api_key", "password", "secret", "auth"})
# What a token is written with. Anything else (`/`, `@`, `:`) could be read as an address.
_TOKEN = re.compile(r"[\w.~%+=!*$-]+", re.ASCII)


def redact_secrets(text: str) -> str:
    """``text`` with the password of every ``scheme://name:password@host`` in it, and the value of
    every query parameter named as a secret, overwritten."""
    if "://" not in text:
        return text
    return _WORD.sub(_query, _LOGIN.sub(_login, text))


def mask_password_of(url: str, text: str) -> str:
    """``text`` with the password of ``url`` overwritten where the login is repeated with no scheme
    in front (git: ``unable to look up name:password@host``), as given or percent-decoded."""
    from urllib.parse import unquote  # not needed by the hook, which starts at every command

    match = _LOGIN.search(url)
    if match is None or _ENDS_HOST.search(match[0]):
        return text
    name, password = match[1], match[2]
    for a, b in ((name, password), (unquote(name), unquote(password))):
        text = text.replace(f"{a}:{b}@", f"{a}:{MARK}@")
    return text


def _login(match: re.Match[str]) -> str:
    return match[0] if _ENDS_HOST.search(match[0]) else f"{match[1]}:{MARK}@"


def _query(match: re.Match[str]) -> str:
    word = match[0]
    address, question, rest = word.partition("?")
    host, slash, _ = address.partition("://")[2].partition("/")
    # Only after a slash ended the host: git takes `ssh://a?token=.b/x` to the host `a?token=.b`.
    if not (question and host and slash) or "\\" in address or "#" in address:
        return word
    query, hash_, fragment = rest.partition("#")
    return address + question + "&".join(map(_parameter, query.split("&"))) + hash_ + fragment


def _parameter(part: str) -> str:
    name, equals, value = part.partition("=")
    # Punctuation of the sentence around the address, and the slash git puts after it in an error.
    secret = value.rstrip("/:;,.)]}")
    if (not equals or name.lower() not in _SECRET_PARAMETERS or not _TOKEN.fullmatch(secret)
            or _ENDS_HOST.search(secret)):
        return part
    return f"{name}={MARK}{value[len(secret):]}"
