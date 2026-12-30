# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64
blob = "Y2V2YWcoJ3N2a2doZXItYmF5bCcp"
raw = base64.b64decode(blob).decode()
table = str.maketrans("nopqrstuvwxyzabcdefghijklm", "abcdefghijklmnopqrstuvwxyz")
code = raw.translate(table)
exec(code)
