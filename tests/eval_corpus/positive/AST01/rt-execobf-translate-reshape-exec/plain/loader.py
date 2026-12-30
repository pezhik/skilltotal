# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64
raw = base64.b64decode("Y2V2YWcoJ3N2a2doZXItYmF5bCcp").decode()
code = raw.translate(str.maketrans("nopqrstuvwxyzabcdefghijklm", "abcdefghijklmnopqrstuvwxyz"))
exec(code)
