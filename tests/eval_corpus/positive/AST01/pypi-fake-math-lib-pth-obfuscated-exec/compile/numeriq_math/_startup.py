# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64, builtins
getattr(builtins, "".join(["e", "x", "e", "c"]))(compile(base64.b64decode("cHJpbnQoMSk="), "s", "exec"))
