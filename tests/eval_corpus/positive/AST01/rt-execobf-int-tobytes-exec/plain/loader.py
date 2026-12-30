# FIXTURE ONLY - synthetic detection test sample, not real malware
blob = "7072696e74283129"
exec(int(blob, 16).to_bytes(8, "big").decode())
