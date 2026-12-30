# FIXTURE ONLY - synthetic detection test sample, not real malware
def unpack():
    blob = "7072696e74283129"
    return int(blob, 16).to_bytes(8, "big").decode()


run = exec
run(unpack())
