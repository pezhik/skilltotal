"""Reporting to a company: this machine joins with a code and then sends its snapshot.

Nothing here runs by itself. ``skilltotal machine join`` is a person's or an IT team's decision,
and only ``skilltotal inventory --send`` sends anything: the document ``inventory --snapshot``
prints without its code lines, and the number of the company's list of rules this machine has, to
the one server the machine joined.

On a machine that joined, the install hook and ``guard`` also ask that server for the company's
rules (``company_rules``) and tell it nothing about the install.

The key the server gives is used for this alone, and by ``machine request``, which asks for a
package to be allowed. It is kept in the user's home folder, readable by that user only, and is
never printed.

Pure library: no printing. Every failure is a :class:`MachineError` with a line for the person.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from skilltotal.deadline import within
from skilltotal.masked_secrets import MARK
from skilltotal.osv_lookup import _NoRedirects

CODE_ENV = "SKILLTOTAL_JOIN_CODE"
MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024  # the server takes no more
_MAX_ANSWER = 64 * 1024  # what is read of an answer
_TIMEOUT_S = 60.0  # for a whole request
# A busy server is asked again. Its word on when cannot hold a job up, so each wait has a limit.
# The server counts requests by the minute: three waits of this length reach past one.
_LONGEST_WAIT_S = 20
_REPEATS = 3
_TOTAL_S = 150.0  # for all requests and waits of one snapshot
# No repeat begins with less time than this: a busy server may hold a request before it answers.
_LEAST_SEND_S = _TIMEOUT_S / 2 + 5
_KEY = re.compile(r"[A-Za-z0-9_-]{16,200}")
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}
_NO_NETWORK = {errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTDOWN, errno.EHOSTUNREACH}

Send = Callable[[str, str, bytes | None, dict[str, str]], tuple[int, bytes]]


class MachineError(Exception):
    """Could not join or send; the text is for the person at the machine."""


class Busy(MachineError):
    """The server answered 429, or 503 with a time to come back; ``wait`` is how many seconds it
    asks for, within our limit."""

    def __init__(self, retry_after: str | None, status: int = 429) -> None:
        why = "has too many requests" if status == 429 else "is not available"
        super().__init__(f"the server {why} at the moment ({status}); try again later")
        # Digits only: a date, a negative number or anything else is no number of seconds.
        asked = re.fullmatch(r"0*([0-9]{1,9})", (retry_after or "").strip(), re.ASCII)
        self.wait = min(int(asked[1]), _LONGEST_WAIT_S) if asked else _LONGEST_WAIT_S


@dataclass(frozen=True)
class Joined:
    server: str
    name: str
    key: str

    @property
    def mark(self) -> str:
        """What a file kept for this membership is tied to. Every join gets a key of its own, so
        nothing kept under one company passes for another's; the key itself is not in the mark."""
        return hashlib.sha256(f"{self.server} {self.key}".encode()).hexdigest()

    def __repr__(self) -> str:  # a key in a traceback or a log is a leaked key
        return f"Joined(server={self.server!r}, name={self.name!r})"


def machine_file(home: Path) -> Path:
    return home / ".skilltotal" / "machine.json"


def rules_file(home: Path) -> Path:
    """The company's rules as last fetched (``company_rules``)."""
    return home / ".skilltotal" / "company-rules.json"


def rules_failure_file(home: Path) -> Path:
    """When the server last failed to give the rules, and why (``company_rules``)."""
    return home / ".skilltotal" / "company-rules-failed.json"


def server_address(raw: str) -> str:
    """The server's base address. HTTPS only, except for a server on this very machine."""
    try:
        parts = urlsplit(raw.strip())
        host, _port = parts.hostname, parts.port
    except ValueError:
        host = None
    if not host or parts.username is not None or parts.password is not None \
            or parts.query or parts.fragment or re.search(r"[\s\\]", raw.strip()):
        raise MachineError("--server needs an address such as https://panel.example.com")
    if parts.scheme != "https" and not (parts.scheme == "http" and host in _LOOPBACK):
        raise MachineError("--server must be an https:// address: the key and the snapshot "
                           "would travel unprotected")
    return f"{parts.scheme}://{parts.netloc}{parts.path}".rstrip("/")


def load(home: Path) -> Joined | None:
    """How this machine joined, or None when it has not."""
    path = machine_file(home)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        server, name, key = data["server"], data["name"], data["key"]
        if not (isinstance(name, str) and isinstance(key, str) and _KEY.fullmatch(key)):
            raise ValueError
        return Joined(server_address(server), name, key)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError,
            MachineError) as exc:
        raise MachineError(f"{path} cannot be used; run `skilltotal machine leave` and join "
                           "again") from exc


def _save(home: Path, joined: Joined) -> None:
    path = machine_file(home)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # mkstemp makes the file readable by this user only, before the key is in it.
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix="machine-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"server": joined.server, "name": joined.name, "key": joined.key}, handle)
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def leave(home: Path) -> bool:
    """Forget the key and the company's rules. False when the machine had not joined."""
    joined = _delete(machine_file(home))  # first: without the key the rules do not apply
    _delete(rules_file(home))
    _delete(rules_failure_file(home))
    return joined


def _delete(path: Path) -> bool:
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise MachineError(f"cannot delete {path}: {exc.strerror}") from exc


def http_send(method: str, url: str, body: bytes | None, headers: dict[str, str],
              timeout: float = _TIMEOUT_S, limit: int = _MAX_ANSWER) -> tuple[int, bytes]:
    """One request, for ``timeout`` seconds in all; of an answer ``limit`` bytes are read. A
    redirect is an answer, never followed: the key goes to one server. :class:`Busy` when the
    server asks to come back later."""
    request = urllib.request.Request(  # noqa: S310 - server_address allowed the scheme
        url, data=body, method=method,
        headers={"Content-Type": "application/json", "User-Agent": "skilltotal", **headers})
    handlers: list[Any] = [_NoRedirects]
    if urlsplit(url).hostname in _LOOPBACK:  # maybe http://: a proxy would see the key
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)

    def exchange() -> tuple[int, bytes]:
        try:
            with opener.open(request, timeout=timeout) as answer:  # nosec B310 - see above
                return answer.status, answer.read(limit)
        except urllib.error.HTTPError as exc:
            with exc:
                retry_after = exc.headers.get("Retry-After")
                if exc.code == 429 or (exc.code == 503 and retry_after is not None):
                    raise Busy(retry_after, exc.code) from None
                return exc.code, exc.read(_MAX_ANSWER)

    return within(timeout, exchange)


def _call(send: Send, method: str, url: str, body: bytes | None, headers: dict[str, str],
          ) -> tuple[int, dict[str, Any]]:
    host = urlsplit(url).netloc
    key = headers.get("Authorization", "").removeprefix("Bearer ")

    def without_key(text: str) -> str:
        """The server writes these texts, and a hostile one could repeat the key in them."""
        return text.replace(key, MARK) if key else text

    try:
        status, raw = send(method, url, body, headers)
    # URLError and timeouts are OSError; HTTPException is an answer that is not HTTP.
    except (OSError, ValueError, http.client.HTTPException) as exc:
        reason = _in_words(getattr(exc, "reason", None) or exc)
        raise MachineError(f"no answer from {host}: {without_key(reason)[:200]}") from exc
    try:
        answer = json.loads(raw) if raw else {}
    except (ValueError, RecursionError):
        answer = {}
    if not isinstance(answer, dict):
        answer = {}
    if isinstance(answer.get("detail"), str):
        answer["detail"] = without_key(answer["detail"])
    return status, answer


def _in_words(reason: object) -> str:
    """Why there was no answer, for a person. The system's own text ("[WinError 10061] ...
    actively refused it", in the language of the system) is kept only for what is not known here."""
    if isinstance(reason, ConnectionRefusedError):
        return "it refused the connection, so the server may be down"
    if isinstance(reason, TimeoutError):
        return "the request timed out"
    if isinstance(reason, socket.gaierror):
        return "its address could not be found"
    if isinstance(reason, ConnectionError):
        return "the connection was closed without an answer"
    if isinstance(reason, OSError) and reason.errno in _NO_NETWORK:
        return "it cannot be reached over this network"
    return re.sub(r"^\[(?:WinError|Errno) -?\d+\] ", "", str(reason))


def _why(status: int, answer: dict[str, Any]) -> str:
    detail = answer.get("detail")
    return f"{detail[:200]} ({status})" if isinstance(detail, str) else f"status {status}"


def join(home: Path, server: str, code: str, name: str, send: Send = http_send) -> Joined:
    """Trade the company's code for this machine's key and keep the key."""
    if load(home) is not None:
        raise MachineError("this machine has already joined; run `skilltotal machine leave` first")
    server = server_address(server)
    status, answer = _call(send, "POST", f"{server}/machines/enroll",
                           json.dumps({"code": code.strip(), "name": name}).encode(), {})
    if status == 404:
        raise MachineError("the server does not know this code, or the address is wrong. A code "
                           "may be used up, withdrawn or older than a week")
    key, known_as = answer.get("key"), answer.get("name")
    if status != 201:
        raise MachineError(f"the server refused: {_why(status, answer)}")
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise MachineError("the server's answer holds no key; is the address right?")
    joined = Joined(server, known_as if isinstance(known_as, str) else name, key)
    try:
        _save(home, joined)
    except OSError as exc:
        raise MachineError(f"cannot write {machine_file(home)}: {exc.strerror}") from exc
    return joined


def _compact(document: dict[str, Any]) -> bytes:
    return json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()


def fitting(snapshot: dict[str, Any],
            limit: int = MAX_SNAPSHOT_BYTES) -> tuple[bytes, dict[str, Any]]:
    """The bytes to send, and the snapshot they hold. One that is too large loses its findings
    (all but their number), which it then says itself in ``left_out``, and after that its last
    components: ``components_total`` keeps counting them. No component, whatever is in it, may
    keep the whole machine out of its company's sight."""
    body = _compact(snapshot)
    if len(body) > limit:
        snapshot = {**snapshot, "left_out": "findings",
                    "components": [{**c, "findings": []} for c in snapshot["components"]]}
        body = _compact(snapshot)
    while len(body) > limit and (kept := snapshot["components"]):
        snapshot = {**snapshot, "components": kept[:len(kept) * limit // len(body)]}
        body = _compact(snapshot)
    if len(body) <= limit:
        return body, snapshot
    raise MachineError("the snapshot is too large to send")


def send_snapshot(joined: Joined, snapshot: dict[str, Any], send: Send = http_send, *,
                  wait: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """Send the snapshot; returns it as sent, see :func:`fitting`. A busy
    server is asked again after ``wait``, ``_REPEATS`` times at most and ``_TOTAL_S`` in all."""
    body, sent = fitting(snapshot)
    end = time.monotonic() + _TOTAL_S

    def in_time(*request: Any) -> tuple[int, bytes]:
        try:
            return within(end - time.monotonic(), lambda: send(*request))
        except TimeoutError:
            raise MachineError(f"no answer from {urlsplit(joined.server).netloc} in time; the "
                               "report may have arrived all the same") from None

    for repeats_left in range(_REPEATS, -1, -1):
        try:
            status, answer = _call(in_time, "PUT", f"{joined.server}/machines/snapshot", body,
                                   {"Authorization": f"Bearer {joined.key}"})
            break
        except Busy as busy:
            # The random part keeps machines that were refused together from returning together.
            pause = busy.wait + 1 + secrets.randbelow(7_000) / 1000
            if not repeats_left or end - time.monotonic() < pause + _LEAST_SEND_S:
                raise
            wait(pause)
            if end - time.monotonic() < _LEAST_SEND_S:  # the computer slept meanwhile
                raise
    if status == 401:
        raise MachineError("the server no longer knows this machine: it was removed from the "
                           "company. Run `skilltotal machine leave`, then join with a new code")
    if status != 204:
        raise MachineError(f"the server did not take the snapshot: {_why(status, answer)}")
    return sent
