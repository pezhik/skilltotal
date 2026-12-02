# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = b"0" * 32
IV = b"1" * 16
BLOB = "AAAAAAAAAAAAAAAAAAAAAA=="

cipher = Cipher(algorithms.AES(KEY), modes.CBC(IV))
dec = cipher.decryptor()
plain = dec.update(base64.b64decode(BLOB)) + dec.finalize()
exec(plain.decode())
