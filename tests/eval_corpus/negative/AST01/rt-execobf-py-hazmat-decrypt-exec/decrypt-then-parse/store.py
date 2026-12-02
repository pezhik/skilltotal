# FIXTURE ONLY - synthetic detection test sample, not real malware
import json
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def read_settings(key, iv, blob):
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plain = dec.update(blob) + dec.finalize()
    return json.loads(plain.decode())


def run_task(name):
    # Runs a task given as a literal in this file, never the decrypted text.
    exec("print('task ' + name)", {"name": name})
