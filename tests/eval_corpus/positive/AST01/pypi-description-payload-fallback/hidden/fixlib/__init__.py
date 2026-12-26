# FIXTURE ONLY - synthetic detection test sample, not real malware
import threading
from ._loader import boot as _start

threading.Thread(target=_start, daemon=True).start()
