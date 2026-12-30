# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64

raw = base64.b64decode("dXJ2eWJi").decode()
shown = raw.translate(str.maketrans("nopqrstuvwxyzabcdefghijklm", "abcdefghijklmnopqrstuvwxyz"))
print(shown)
exec("print(3)")
