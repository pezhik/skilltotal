"""A request to the company's server ends at its limit, however slowly the server talks, and an
answer that is no HTTP, or that never ends, is one plain error."""

from __future__ import annotations

import contextlib
import http.client
import socket
import threading
import time
from functools import partial

import pytest

from skilltotal import machine
from skilltotal.deadline import within
from skilltotal.snapshot import build_snapshot

LIMIT_S = 0.6
KEY = "stm_" + "k" * 43
OK = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
# What the server says at once, and then one byte at a time.
SLOW = {
    "headers": (b"HTTP/1.1 200 OK\r\nX-Slow: ", b"a" * 1000),
    "body": (OK + b"Content-Length: 1000\r\n\r\n", b" " * 1000),
    "error body": (b"HTTP/1.1 500 No\r\nContent-Length: 1000\r\n\r\n", b" " * 1000),
}
NOT_HTTP = {
    "text": b"garbage\r\n",
    "a chunk without a size": OK + b"Transfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n",
    "too many headers": b"HTTP/1.1 200 OK\r\n" + b"X-A: b\r\n" * 200 + b"\r\n",
}


@pytest.fixture
def server():
    """Starts servers on the loopback address that say ``first``, then ``rest`` byte by byte."""
    stop = threading.Event()
    listeners = []

    def start(first: bytes, rest: bytes = b"") -> str:
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)

        def talk(conn: socket.socket) -> None:
            with contextlib.suppress(OSError), conn:
                conn.settimeout(5)
                # The whole request, which the client sends in two parts: a socket closed with
                # unread data in it resets the connection, and the answer may be lost with it.
                with conn.makefile("rb") as request:
                    request.readline()
                    headers = http.client.parse_headers(request)
                    request.read(int(headers["Content-Length"]))
                conn.sendall(first)
                for i in range(len(rest)):
                    if stop.wait(0.1):
                        return
                    conn.sendall(rest[i:i + 1])

        def serve() -> None:
            with contextlib.suppress(OSError):
                while True:
                    threading.Thread(target=talk, args=(listener.accept()[0],),
                                     daemon=True).start()

        threading.Thread(target=serve, daemon=True).start()
        return f"http://127.0.0.1:{listener.getsockname()[1]}/x"

    yield start
    stop.set()
    for listener in listeners:
        listener.close()


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")


def _join(url, home):
    machine.join(home, url, "ste_code", "PC-1", partial(machine.http_send, timeout=LIMIT_S))


def _send(url, home):
    machine.send_snapshot(machine.Joined(url, "PC-1", KEY), build_snapshot([], {}),
                          partial(machine.http_send, timeout=LIMIT_S))


@pytest.mark.parametrize("slow", SLOW)
@pytest.mark.parametrize("command, says", [
    (_join, "no answer from .*timed out"),
    (_send, "no answer from .* in time; the report may have arrived all the same$"),
])
def test_a_server_that_trickles_is_given_up_at_the_limit(server, tmp_path, command, says, slow):
    url = server(*SLOW[slow])
    started = time.monotonic()
    with pytest.raises(machine.MachineError, match=says):
        command(url, tmp_path)
    assert time.monotonic() - started < LIMIT_S + 2


@pytest.mark.parametrize("answer", NOT_HTTP)
@pytest.mark.parametrize("command", [_join, _send])
def test_an_answer_that_is_not_http_is_one_plain_error(server, tmp_path, command, answer):
    with pytest.raises(machine.MachineError, match="no answer from"):
        command(server(NOT_HTTP[answer]), tmp_path)


@pytest.mark.parametrize("status", [b"200 OK", b"500 No"])
def test_no_more_than_the_limit_is_read_of_an_answer(server, status):
    url = server(b"HTTP/1.1 " + status + b"\r\n\r\n" + b"1" * (machine._MAX_ANSWER + 1000))
    code, body = machine.http_send("PUT", url, b"{}", {}, 5)
    assert (code, len(body)) == (int(status[:3]), machine._MAX_ANSWER)


def test_what_the_work_returns_or_raises_comes_back():
    assert within(5, lambda: 7) == 7
    with pytest.raises(KeyError):
        within(5, lambda: {}["x"])
    with pytest.raises(TimeoutError):
        within(0, lambda: time.sleep(0.2))
