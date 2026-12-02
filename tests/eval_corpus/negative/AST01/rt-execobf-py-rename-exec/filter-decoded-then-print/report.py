# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64

blob = "cHJpbnQoMSk="
raw = base64.b64decode(blob).decode()
code = "\n".join(l for l in raw.splitlines() if l.strip())
print(code)
exec("print('done')")
