# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64


def restore():
    raw = base64.b64decode("Y2V2YWcoJ3N2a2doZXItYmF5bCcp").decode()
    return raw.translate(str.maketrans("nopqrstuvwxyzabcdefghijklm", "abcdefghijklmnopqrstuvwxyz"))


exec(restore())
