"""One limit on a whole network request.

``timeout`` in urllib covers one network step. A server that sends a byte now and then never
reaches it, so a request limited by it alone lasts as long as that server likes.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import TypeVar

T = TypeVar("T")
_STEP_S = 0.25  # Windows does not deliver Ctrl+C to a thread that waits for another


def within(seconds: float, work: Callable[[], T]) -> T:
    """What ``work`` returns or raises, or TimeoutError after ``seconds`` in all, name lookup and
    a trickle of data included. The work goes on in a daemon thread that nobody waits for."""
    done: list[T] = []
    failed: list[BaseException] = []

    def run() -> None:
        try:
            done.append(work())
        except BaseException as exc:  # noqa: BLE001 - raised again below, in the caller's thread
            failed.append(exc)

    end = time.monotonic() + seconds
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    while thread.is_alive() and (left := end - time.monotonic()) > 0:
        thread.join(min(left, _STEP_S))
    if done:
        return done[0]
    if failed:
        raise failed[0]
    raise TimeoutError("timed out")
